// Stream compression across implementations (spec/compression.md): each
// side compresses and the other decodes, and a side without compression,
// either one, leaves streams uncompressed both ways.
import { expect, inject, test } from "vitest";
import { deflate } from "./compress/index.ts";
import { type Conn, dial, FEATURE_GENESIS_RETIRE, FEATURE_STREAM_ENCODINGS } from "./conn.ts";
import type { Stream } from "./mux/stream.ts";
import type { Bytes } from "./noise/crypto.ts";
import { importKeypair } from "./noise/import.ts";
import { fromHex } from "./noise/testutil.ts";

const echo = inject("echo");

async function connect(url: string, withoutCodec = false): Promise<Conn> {
  return dial(url, {
    app: "interop",
    network: fromHex(echo.network),
    keypair: await importKeypair(fromHex(echo.clientPkcs8), fromHex(echo.clientPublic)),
    remote: fromHex(echo.key),
    credentials: echo.clientCredentials.split(",").map(fromHex),
    ...(!withoutCodec && { compression: deflate }),
  });
}

// messages are synthetic JSON records of a streamed reply, of every size
// from a few bytes to more than a block.
function messages(): Bytes[] {
  const enc = new TextEncoder();
  const out: Bytes[] = [];
  for (let i = 0; i < 300; i++) {
    out.push(
      enc.encode(`{"type":"delta","seq":${i},"text":"part ${i % 17} of a synthetic reply"}`),
    );
  }
  out.push(enc.encode("x"));
  out.push(enc.encode(`{"type":"tool_result","output":"${"line of a file\\n".repeat(6000)}"}`));
  const random = new Uint8Array(70_000);
  for (let i = 0; i < random.length; i += 65536) {
    crypto.getRandomValues(random.subarray(i, Math.min(random.length, i + 65536)));
  }
  out.push(random);
  return out;
}

async function readAll(st: Stream): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  let n = 0;
  for (let c = await st.read(); c; c = await st.read()) {
    parts.push(c.slice());
    n += c.length;
  }
  const out = new Uint8Array(n);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

// roundTrip writes every message on a stream the Go Node echoes, and
// checks what comes back.
async function roundTrip(conn: Conn, compress: boolean): Promise<Stream> {
  const st = conn.openStream({ compress });
  const msgs = messages();
  const back = readAll(st);
  for (const m of msgs) await st.write(m);
  await st.closeWrite();
  const got = await back;
  const want = new Uint8Array(msgs.reduce((n, m) => n + m.length, 0));
  let off = 0;
  for (const m of msgs) {
    want.set(m, off);
    off += m.length;
  }
  expect(got.length).toBe(want.length);
  expect(got).toEqual(want);
  return st;
}

test("TypeScript compresses, Go decodes and compresses back", async () => {
  const conn = await connect(echo.url);
  try {
    expect(conn.features & FEATURE_STREAM_ENCODINGS).toBe(FEATURE_STREAM_ENCODINGS);
    // The Node greets with a stream of its own, compressed.
    const greeting = await conn.acceptStream();
    expect(greeting.compressed).toBe(true);
    expect((await readAll(greeting)).length).toBeGreaterThan(0);
    const st = await roundTrip(conn, true);
    expect(st.compressed).toBe(true);
    // Write compression off for part of the stream: plain blocks.
    const toggled = conn.openStream({ compress: true });
    const back = readAll(toggled);
    await toggled.write(new TextEncoder().encode("compressed, "));
    toggled.setWriteCompression(false);
    await toggled.write(new TextEncoder().encode("a secret as it is, "));
    toggled.setWriteCompression(true);
    await toggled.write(new TextEncoder().encode("compressed again"));
    await toggled.closeWrite();
    expect(new TextDecoder().decode(await back)).toBe(
      "compressed, a secret as it is, compressed again",
    );
    // A stream not asked to be compressed is not.
    expect((await roundTrip(conn, false)).compressed).toBe(false);
  } finally {
    conn.close();
  }
});

test("TypeScript without the codec with Go: uncompressed both ways", async () => {
  const conn = await connect(echo.url, true);
  try {
    expect(conn.features).toBe(FEATURE_GENESIS_RETIRE);
    const greeting = await conn.acceptStream();
    expect(greeting.compressed).toBe(false);
    expect((await roundTrip(conn, true)).compressed).toBe(false);
  } finally {
    conn.close();
  }
});

test("Go without compression with TypeScript: uncompressed both ways", async () => {
  const conn = await connect(echo.plainURL);
  try {
    expect(conn.features).toBe(FEATURE_GENESIS_RETIRE);
    const greeting = await conn.acceptStream();
    expect(greeting.compressed).toBe(false);
    expect((await roundTrip(conn, true)).compressed).toBe(false);
  } finally {
    conn.close();
  }
});
