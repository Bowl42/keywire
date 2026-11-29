// Prints how long a 22 MB burst of 1 KiB records the Go Node sends takes
// to arrive, compressed and not, the round trip of one small message each
// way, and how long a burst of the same records takes to reach the Go
// Node; run with `pnpm perf`. Each record is written on its own, as a log
// read or a collection sync sends them.
import { expect, inject, test } from "vitest";
import { deflate } from "./compress/index.ts";
import { type Conn, dial } from "./conn.ts";
import type { Stream } from "./mux/stream.ts";
import type { Bytes } from "./noise/crypto.ts";
import { importKeypair } from "./noise/import.ts";
import { fromHex } from "./noise/testutil.ts";
import { INTEROP_APP } from "./test-interop.ts";

const echo = inject("echo");
const TOTAL = 22 << 20;

function browser(): string {
  const ua = navigator.userAgent;
  return /Firefox/.test(ua)
    ? "firefox"
    : /Chrome/.test(ua)
      ? "chromium"
      : /Safari/.test(ua)
        ? "webkit"
        : "node";
}

async function connect(): Promise<Conn> {
  return dial(echo.url, {
    app: INTEROP_APP,
    network: fromHex(echo.network),
    keypair: await importKeypair(fromHex(echo.clientPkcs8), fromHex(echo.clientPublic)),
    remote: fromHex(echo.key),
    credentials: echo.clientCredentials.split(",").map(fromHex),
    compression: deflate,
  });
}

// burst asks the Go Node for TOTAL bytes of records and resolves with the
// milliseconds until the last arrived.
async function burst(conn: Conn, compress: boolean): Promise<number> {
  const st: Stream = conn.openStream({ compress });
  expect(st.compressed).toBe(compress);
  const t = performance.now();
  await st.write(new TextEncoder().encode(`keywire-burst ${TOTAL}\n`));
  await st.closeWrite();
  let got = 0;
  for (let c = await st.read(); c; c = await st.read()) got += c.length;
  const ms = performance.now() - t;
  expect(got).toBeGreaterThanOrEqual(TOTAL);
  return ms;
}

// records returns about TOTAL bytes of log-like JSON records of about
// 1 KiB each, with their 4-byte length, as the Go Node's burst.
function records(): Bytes[] {
  const words =
    "the a to of and in is it that for on with as this be are you function return error value file line test go type string int data stream message chunk buffer read write open close config limit default window session peer key node relay path frame record handler context result status request response json proto field index count size bytes".split(
      " ",
    );
  let seed = 7;
  const rand = () => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return seed / 2147483648;
  };
  const enc = new TextEncoder();
  const out: Bytes[] = [];
  for (let size = 0, seq = 0; size < TOTAL; seq++) {
    let text = "";
    for (const n = 700 + Math.floor(rand() * 500); text.length < n; )
      text += `${words[Math.floor(words.length * rand() ** 3)]} `;
    const body = enc.encode(
      JSON.stringify({ seq, ts: 1700000000000 + seq * 37, kind: "entry", text }),
    );
    const m = new Uint8Array(4 + body.length);
    new DataView(m.buffer).setUint32(0, body.length);
    m.set(body, 4);
    out.push(m);
    size += m.length;
  }
  return out;
}

// send writes the records to the Go Node, each awaited, and resolves with
// the milliseconds until the Node has read them all.
async function send(conn: Conn, compress: boolean, msgs: Bytes[]): Promise<number> {
  const st: Stream = conn.openStream({ compress });
  const t = performance.now();
  await st.write(new TextEncoder().encode("keywire-drain\n"));
  for (const m of msgs) await st.write(m);
  await st.closeWrite();
  const answer = await st.read();
  const ms = performance.now() - t;
  const total = msgs.reduce((n, m) => n + m.length, 0);
  expect(Number(new TextDecoder().decode(answer!))).toBe(total);
  return ms;
}

// roundTrip echoes a 130-byte message n times and returns the median and
// worst round trips in µs.
async function roundTrip(conn: Conn, compress: boolean, n: number): Promise<[number, number]> {
  const st = conn.openStream({ compress });
  const msg = new TextEncoder().encode(
    `{"type":"delta","seq":1,"role":"assistant","text":"part 1 of a synthetic reply, padded to size ...."}`.padEnd(
      130,
      ".",
    ),
  );
  const times: number[] = [];
  let pending = new Uint8Array(0);
  for (let i = 0; i < n; i++) {
    const t = performance.now();
    await st.write(msg);
    while (pending.length < msg.length) {
      const c = await st.read();
      if (!c) throw new Error("echo ended");
      const next = new Uint8Array(pending.length + c.length);
      next.set(pending);
      next.set(c, pending.length);
      pending = next;
    }
    pending = pending.subarray(msg.length);
    times.push((performance.now() - t) * 1e3);
  }
  await st.closeWrite();
  times.sort((a, b) => a - b);
  return [times[Math.floor(n / 2)]!, times[n - 1]!];
}

test("burst from Go and small round trips", { timeout: 300_000 }, async () => {
  const conn = await connect();
  try {
    const rows: string[] = [];
    for (const compress of [false, true]) {
      // Round trips first, on a connection not yet busy with bursts.
      await roundTrip(conn, compress, 100);
      const [p50, worst] = await roundTrip(conn, compress, 1000);
      await burst(conn, compress); // warm up
      const runs: number[] = [];
      for (let i = 0; i < 3; i++) runs.push(await burst(conn, compress));
      runs.sort((a, b) => a - b);
      rows.push(
        `${compress ? "deflate" : "plain  "} burst 22 MB median ${runs[1]!.toFixed(0)} ms (${(TOTAL / runs[1]! / 1e3).toFixed(0)} MB/s)  round trip 130 B p50 ${p50.toFixed(0)} µs worst ${worst.toFixed(0)} µs`,
      );
    }
    const msgs = records();
    for (const compress of [false, true]) {
      await send(conn, compress, msgs); // warm up
      const runs: number[] = [];
      for (let i = 0; i < 3; i++) runs.push(await send(conn, compress, msgs));
      runs.sort((a, b) => a - b);
      rows.push(
        `${compress ? "deflate" : "plain  "} burst 22 MB to Go, awaited writes, median ${runs[1]!.toFixed(0)} ms (${(TOTAL / runs[1]! / 1e3).toFixed(0)} MB/s)`,
      );
    }
    console.log(`PERF ${browser()} bursts from and to Go\n${rows.join("\n")}`);
  } finally {
    conn.close();
  }
});
