import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { type Conn, FEATURE_GENESIS_RETIRE, registerService } from "./conn.ts";
import { GuestRevocationsSchema, TokenKind } from "./gen/keywire/v1/guest_pb.ts";
import { RecordKind } from "./gen/keywire/v1/roster_pb.ts";
import { REVOCATION_SERVICE, startRevocationPush } from "./guest/revocations.ts";
import { bytes, fixture, now, record } from "./guest/test-fixture.ts";
import { acceptGuest, paths } from "./guest/test-path.ts";
import { dialGuestPath } from "./guest.ts";
import type { Stream } from "./mux/stream.ts";
import { decode } from "./strict-proto.ts";

const cleanup: { close(): void }[] = [];
beforeEach(() => vi.spyOn(Date, "now").mockReturnValue(now));
afterEach(() => {
  for (const c of cleanup.splice(0)) c.close();
  vi.restoreAllMocks();
});

async function readAll(st: Stream): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  for (let c = await st.read(); c; c = await st.read()) parts.push(c);
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

// records decodes the batches of one push.
function records(b: Uint8Array): string[] {
  const out: string[] = [];
  for (let off = 0; off < b.length; ) {
    const size = new DataView(b.buffer, b.byteOffset + off).getUint32(0);
    out.push(
      ...decode(GuestRevocationsSchema, b.subarray(off + 4, off + 4 + size)).records.map(
        bytesToHex,
      ),
    );
    off += 4 + size;
  }
  return out;
}

// connect dials a guest connection to a stand-in Node that collects every
// push on service 8, or with stall, takes each and never answers.
async function connect(opts: { share?: boolean; stall?: boolean } = {}) {
  const f = await fixture();
  const { local, remote } = await paths(cleanup);
  const pushes: string[][] = [];
  const pushed = { notify: () => {} };
  const setup = (conn: Conn) =>
    registerService(conn, REVOCATION_SERVICE, (st) => {
      if (opts.stall) {
        pushes.push([]);
        return;
      }
      void (async () => {
        pushes.push(records(await readAll(st)));
        await st.closeWrite();
        pushed.notify();
      })();
    });
  const accepted = acceptGuest(remote, f, cleanup, undefined, setup);
  const share = opts.share === false ? {} : { share: f.token(TokenKind.SHARE) };
  const conn = await dialGuestPath(local, { ...f.opts, ...share });
  cleanup.push(conn);
  await accepted;
  const next = (count: number) =>
    vi.waitUntil(() => pushes.length >= count, { timeout: 3000, interval: 20 });
  return { ...f, conn, pushes, next };
}

test("a Network guest with a share pushes its revocation set, and again as it changes", async () => {
  const f = await connect();
  await f.next(1);
  expect(f.pushes[0]).toEqual(f.opts.roster.revocations().map(bytesToHex));
  expect(f.pushes[0]).toEqual([bytesToHex(f.guestGenesis)]);
  // A revoke changes the set: pushed again after the debounce.
  const revoke = record(f.guestNetwork, f.guestSigner, {
    kind: RecordKind.REVOKE,
    subjectNoiseKey: bytes(77),
  });
  f.opts.roster.apply([revoke], now);
  await f.next(2);
  expect(f.pushes[1]).toEqual([bytesToHex(f.guestGenesis), bytesToHex(revoke)]);
  // A change that leaves the set as it is pushes nothing.
  f.opts.roster.apply(
    [record(f.guestNetwork, f.guestSigner, { kind: RecordKind.NETWORK, name: "Renamed" })],
    now,
  );
  await new Promise((r) => setTimeout(r, 1000));
  expect(f.pushes).toHaveLength(2);
  // Once closed, it watches the roster no more.
  f.conn.close();
  await f.conn.closed;
  f.opts.roster.apply(
    [
      record(f.guestNetwork, f.guestSigner, {
        kind: RecordKind.REVOKE,
        subjectNoiseKey: bytes(78),
      }),
    ],
    now,
  );
  await new Promise((r) => setTimeout(r, 800));
  expect(f.pushes).toHaveLength(2);
});

test("a guest with no share pushes nothing", async () => {
  const f = await connect({ share: false });
  await new Promise((r) => setTimeout(r, 300));
  expect(f.pushes).toHaveLength(0);
});

test("a roster watched 64 times takes no more pushing guest", async () => {
  const f = await fixture();
  const stops = Array.from({ length: 64 }, () => f.opts.roster.watch(() => {}));
  expect(() => f.opts.roster.watch(() => {})).toThrow(RangeError);
  const { local } = await paths(cleanup);
  await expect(
    dialGuestPath(local, { ...f.opts, share: f.token(TokenKind.SHARE) }),
  ).rejects.toThrow(RangeError);
  for (const stop of stops) stop();
  // A watcher that throws keeps neither the others nor the merge from going on.
  let told = 0;
  f.opts.roster.watch(() => {
    throw new Error("synthetic");
  });
  f.opts.roster.watch(() => told++);
  f.opts.roster.apply(
    [
      record(f.guestNetwork, f.guestSigner, {
        kind: RecordKind.REVOKE,
        subjectNoiseKey: bytes(79),
      }),
    ],
    now,
  );
  expect(told).toBe(1);
});

test("changes while pushes stall queue one push more, not one each", async () => {
  // No share: the test starts the pushing itself, with a short debounce.
  const f = await connect({ share: false, stall: true });
  const push = startRevocationPush(f.conn, f.opts.roster, () => {}, 5);
  await f.next(1);
  let most = 0;
  for (let i = 0; i < 100; i++) {
    f.opts.roster.apply(
      [
        record(f.guestNetwork, f.guestSigner, {
          kind: RecordKind.REVOKE,
          subjectNoiseKey: bytes(100 + i),
        }),
      ],
      now,
    );
    push.changed();
    await new Promise((r) => setTimeout(r, 10));
    most = Math.max(most, push.pending());
  }
  // The first push stalls: no other is started, and at most one waits.
  expect(f.pushes).toHaveLength(1);
  expect(most).toBeLessThanOrEqual(2);
});

test("an anonymous guest pushes nothing", async () => {
  const f = await fixture();
  const { local, remote } = await paths(cleanup);
  let opened = 0;
  const accepted = acceptGuest(remote, f, cleanup, undefined, (conn) =>
    registerService(conn, REVOCATION_SERVICE, () => opened++),
  );
  const conn = await dialGuestPath(local, {
    app: f.opts.app,
    network: f.network,
    keypair: f.keypair,
    remote: f.remote.publicKey,
    anonymous: true,
    share: f.token(TokenKind.SHARE, { anonymous: true, grantee: f.keypair.publicKey }),
  });
  cleanup.push(conn);
  await accepted;
  await new Promise((r) => setTimeout(r, 300));
  expect(opened).toBe(0);
});

test("a genesis-retire goes only to a Node stating feature bit 2", async () => {
  const f = await connect({ share: false });
  // The guest Network's genesis owner retired by a second owner.
  const second = bytes(61);
  const addSecond = record(f.guestNetwork, f.guestSigner, {
    kind: RecordKind.OWNER_ADD,
    subjectSigningKey: ed25519.getPublicKey(second),
    subjectNoiseKey: bytes(62),
    name: "Second owner",
    nodeId: bytes(63, 16),
  });
  const retire = record(f.guestNetwork, second, {
    kind: RecordKind.GENESIS_RETIRE,
    subjectSigningKey: ed25519.getPublicKey(f.guestSigner),
    pinnedOwnerAdds: [sha256(addSecond)],
  });
  const result = f.opts.roster.apply([addSecond, retire], now);
  expect(result.results.every((r) => r.accepted)).toBe(true);
  expect(f.opts.roster.retired()).toBe(true);
  // The stand-in Node states no features, as an earlier Node: the set
  // without the genesis-retire, which such a Node takes whole.
  expect(f.conn.features & FEATURE_GENESIS_RETIRE).toBe(0n);
  startRevocationPush(f.conn, f.opts.roster, () => {}, 5);
  await f.next(1);
  expect(f.pushes[0]).not.toContain(bytesToHex(retire));
  expect(f.pushes[0]).toEqual(f.opts.roster.revocations(false).map(bytesToHex));
  // As if it had stated bit 2: the whole set.
  Object.defineProperty(f.conn, "features", { value: f.conn.features | FEATURE_GENESIS_RETIRE });
  startRevocationPush(f.conn, f.opts.roster, () => {}, 5);
  await f.next(2);
  expect(f.pushes[1]).toEqual(f.opts.roster.revocations().map(bytesToHex));
  expect(f.pushes[1]).toContain(bytesToHex(retire));
  expect(f.pushes[1]).toHaveLength(f.pushes[0]!.length + 1);
});
