// State and stream compression (spec/state.md, 5.5): a client asks for
// compression on the streams whose answers may be compressed, writing its
// own plain; a shared collection's sync batches are compressed only where
// the sending side declares it.
import { afterEach, describe, expect, test } from "vitest";
import { deflate } from "../compress/index.ts";
import type { StreamOptions } from "../conn.ts";
import type { ExtensionLink } from "../extension.ts";
import type { Stream } from "../mux/stream.ts";
import type { StateOptions } from "./state.ts";
import { connect, type Device, device, text } from "./test-links.ts";
import { TestNode } from "./test-node.ts";

const ROWS = 400;
const jsonRow = (i: number) =>
  text.encode(
    `{"type":"message","seq":${i},"role":"assistant","text":"part ${i % 11} of a synthetic reply, repeated as replies are"}`,
  );

const open: Device[] = [];
afterEach(async () => {
  for (const d of open.splice(0)) await d.state.close();
});

async function dev(opts: StateOptions, role: "owner" | "member"): Promise<Device> {
  const d = await device(opts, role);
  open.push(d);
  await d.state.ready();
  return d;
}

const limits = { maxEntries: 4096, maxBytes: 1 << 22 };

describe("shared sync", () => {
  // exchange syncs two owners, a holding ROWS rows in each of notes and
  // keys, and returns the bytes a wrote.
  async function exchange(declared: boolean): Promise<number> {
    // A long debounce keeps to the one exchange the dialer opens as it
    // connects: a second, racing it, would send the rows again.
    const cols = (): StateOptions => ({
      debounceMs: 10_000,
      collections: [
        { name: "keys", limits },
        { name: "notes", limits, compress: declared },
      ],
    });
    const a = await dev(cols(), "owner");
    const b = await dev(cols(), "owner");
    await a.state.update((tx) => {
      for (let i = 0; i < ROWS; i++) {
        tx.put("notes", `${i}`, jsonRow(i));
        tx.put("keys", `${i}`, jsonRow(i));
      }
    });
    const c = connect(a, b, { compression: deflate });
    try {
      await expect
        .poll(() => [...b.state.rows("notes")].length + [...b.state.rows("keys")].length, {
          timeout: 5_000,
        })
        .toBe(2 * ROWS);
      return c.bytes().a + c.bytes().b;
    } finally {
      c.end();
    }
  }

  test("only the batches of a collection declared compressed are compressed", async () => {
    const declared = await exchange(true);
    const none = await exchange(false);
    // keys, never compressed, is about half of it either way.
    expect(declared).toBeGreaterThan(none * 0.4);
    expect(declared).toBeLessThan(none * 0.7);
  });

  test("without a codec nothing is compressed, declared or not", async () => {
    const cols = (): StateOptions => ({
      debounceMs: 5,
      collections: [{ name: "notes", limits, compress: true }],
    });
    const a = await dev(cols(), "owner");
    const b = await dev(cols(), "owner");
    await a.state.update((tx) => {
      for (let i = 0; i < ROWS; i++) tx.put("notes", `${i}`, jsonRow(i));
    });
    const c = connect(a, b);
    try {
      await expect.poll(() => [...b.state.rows("notes")].length).toBe(ROWS);
      expect(c.bytes().a + c.bytes().b).toBeGreaterThan(ROWS * jsonRow(100).length);
    } finally {
      c.end();
    }
  });

  test("a State that declares nothing compressed opens plain exchanges", async () => {
    const a = await dev({ debounceMs: 5, collections: [{ name: "notes", limits }] }, "owner");
    const b = await dev({ debounceMs: 5, collections: [{ name: "notes", limits }] }, "owner");
    const streams: Stream[] = [];
    const c = connect(a, b, { compression: deflate });
    const opened = c.ab.openStream;
    c.ab.openStream = (o?: StreamOptions) => {
      const st = opened(o);
      streams.push(st);
      return st;
    };
    try {
      await a.state.update((tx) => tx.put("notes", "x", jsonRow(1)));
      await expect.poll(() => b.state.get("notes", "x") !== undefined).toBe(true);
      expect(streams.length).toBeGreaterThan(0);
      for (const st of streams) expect(st.compressed).toBe(false);
    } finally {
      c.end();
    }
  });
});

describe("Remote", () => {
  // setup links a client's Remote to node; spy records the order of each
  // stream's writes and its write-compression settings.
  async function setup(compression: boolean) {
    const node = new TestNode();
    const d = await dev({ collections: [] }, "member");
    const r = d.state.node(node.key);
    const events: string[][] = [];
    const ext = {
      connected: (l: ExtensionLink) => {
        const inner = l.openStream;
        d.ext.connected?.({
          ...l,
          openStream: (o?: StreamOptions) => {
            const st = inner(o);
            const log: string[] = [];
            events.push(log);
            const write = st.write.bind(st);
            const set = st.setWriteCompression.bind(st);
            st.write = (b) => {
              log.push("write");
              return write(b);
            };
            st.setWriteCompression = (on) => {
              log.push(`compress ${on}`);
              set(on);
            };
            return st;
          },
        });
      },
      ended: (l: ExtensionLink) => d.ext.ended?.(l),
    };
    node.link(ext, "member", compression ? deflate : undefined);
    await expect.poll(() => r.state).toBe("connected");
    return { node, r, events };
  }

  test("asks for compression where answers may be compressed, writing plain", async () => {
    const { node, r, events } = await setup(true);
    node.put("coll", "a", "1");
    node.append("log", "x");
    node.blobs.set("b", new Uint8Array(10));
    const m = r.mirror("coll");
    await expect.poll(() => m.synced).toBe(true);
    let got = 0;
    r.log("log", {
      entries: () => {
        got++;
      },
    });
    await expect.poll(() => got).toBeGreaterThan(0);
    await r.readBlob("b");
    await r.query("upper", text.encode("x")).catch(() => {});
    await r.command("put", text.encode("coll\0b\0v"));
    const by = (request: string) => node.served.filter((s) => s.request === request);
    for (const req of ["subscribe", "subscribeLog", "readBlob", "query"])
      expect(by(req).every((s) => s.compressed) && by(req).length > 0, req).toBe(true);
    for (const req of ["info", "command"])
      expect(by(req).every((s) => !s.compressed) && by(req).length > 0, req).toBe(true);
    // Every stream turned its write compression off before writing.
    for (const log of events) expect(log[0], log.join(",")).toBe("compress false");
  });

  test("without a codec on the connection, no stream is compressed", async () => {
    const { node, r } = await setup(false);
    node.put("coll", "a", "1");
    const m = r.mirror("coll");
    await expect.poll(() => m.synced).toBe(true);
    expect(node.served.length).toBeGreaterThan(0);
    expect(node.served.every((s) => !s.compressed)).toBe(true);
  });
});
