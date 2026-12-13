import { hexToBytes } from "@noble/hashes/utils.js";
import { afterEach, expect, test } from "vitest";
import vectors from "../../../../../testdata/vectors/mux/pongs.json";
import type { Bytes } from "../noise/crypto.ts";
import { SessionClosed } from "./errors.ts";
import { encodeFrame, type Frame, FrameType, parseFrame } from "./frame.ts";
import { nextTask } from "./nexttask.ts";
import { type Records, Session } from "./session.ts";

// capture keeps what a session writes.
class Capture implements Records {
  records: Bytes[] = [];
  write(record: Bytes): void {
    this.records.push(record.slice());
  }
  close(): void {}
}

const open: Session[] = [];
afterEach(() => {
  for (const s of open.splice(0)) s.fail(new SessionClosed("test over"));
});

const settle = async (): Promise<void> => {
  for (let i = 0; i < 4; i++) await new Promise<void>((r) => nextTask(r));
};

const payload = (n: number): Bytes => new Uint8Array(8).fill(n);
const hex = (b: Bytes): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

// pongs is the payload of every PONG written, in order, as hex.
function pongs(link: Capture): string[] {
  const out: string[] = [];
  for (const record of link.records) {
    for (let off = 0; off < record.length; ) {
      const [f, next] = parseFrame(record, off);
      if (f.type === FrameType.Pong) out.push(hex(f.data!));
      off = next;
    }
  }
  return out;
}

// pingsInOneRecord hands the session one record with a PING per payload, so
// every one is read before the flush that answers them.
function pingsInOneRecord(payloads: Bytes[]): Capture {
  return recordRead(
    payloads.map((data) => encodeFrame({ type: FrameType.Ping, stream: 0, data } satisfies Frame)),
  );
}

// recordRead hands a session the frames as one record and returns what it
// writes.
function recordRead(frames: Bytes[]): Capture {
  const link = new Capture();
  const s = new Session(link, {
    dialer: false,
    maxStreams: 8,
    acceptBacklog: 4,
    keepAliveMs: 3_600_000,
    timeoutMs: 3_600_000,
    stallTimeoutMs: 3_600_000,
  });
  open.push(s);
  const record = new Uint8Array(frames.reduce((n, f) => n + f.length, 0));
  let off = 0;
  for (const f of frames) {
    record.set(f, off);
    off += f.length;
  }
  s.receive(record);
  return link;
}

// A PING read before the reply to the one before it is written is answered
// too: dropping the earlier reply would leave its sender's heartbeat to
// expire as a loss on a healthy path.
test("pings read before the flush are all answered, in order", async () => {
  const link = pingsInOneRecord([payload(1), payload(2)]);
  await settle();
  expect(pongs(link)).toEqual([payload(1), payload(2)].map(hex));
});

// Pending replies are bounded: past four the oldest go.
test("pending pongs are bounded to the latest four", async () => {
  const link = pingsInOneRecord(Array.from({ length: 10 }, (_, i) => payload(i + 1)));
  await settle();
  expect(pongs(link)).toEqual([7, 8, 9, 10].map((n) => hex(payload(n))));
});

// The shared vectors say the same of the Go session.
test("there are shared pong vectors", () => {
  expect(vectors.cases.length).toBeGreaterThan(0);
});

test.each(vectors.cases)("shared pong vector: $name", async (c) => {
  const link = recordRead([hexToBytes(c.record)]);
  await settle();
  expect(pongs(link)).toEqual(c.pongs);
});
