import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { afterEach, expect, test, vi } from "vitest";
import { deflate } from "./compress/index.ts";
import { defaultLimits, dial, dialPath, limitsOf, MAX_PAIR_DATA, prologue } from "./conn.ts";
import { PairAcceptedSchema, PairKind, PairRequestSchema } from "./gen/keywire/v1/pair_pb.ts";
import { RecordKind } from "./gen/keywire/v1/roster_pb.ts";
import { fixture, now, record } from "./guest/test-fixture.ts";
import { type Bytes, generateKeypair, type Keypair } from "./noise/crypto.ts";
import { Handshake } from "./noise/handshake.ts";
import { pair } from "./pair.ts";
import { TEST_APP } from "./test-app.ts";
import { WsPath } from "./ws.ts";

const url = "ws://pairing.test";
const empty = new Uint8Array(0);

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

// Complete the Noise exchange, then leave the pairing confirmation pending.
// second is what the responder's second message carries.
// network and dialer, if given, are the Network and the dialing device's key;
// knock takes a knock (Noise XX, no secret) instead of an invite.
async function responder(
  confirmation?: Bytes,
  second: Bytes = empty,
  {
    network = new Uint8Array(32).fill(3),
    dialer,
    knock = false,
  }: { network?: Bytes; dialer?: Keypair; knock?: boolean } = {},
) {
  let request: Bytes | undefined;
  let header: Bytes | undefined;
  const secret = new Uint8Array(32).fill(7);
  const keypair = await generateKeypair();
  const hs = await Handshake.create({
    pattern: knock ? "XX" : "XXpsk3",
    initiator: false,
    prologue: prologue(TEST_APP, network, knock ? 3 : 2),
    static: keypair,
    ...(!knock && { psk: secret }),
  });
  let reply: Promise<Bytes>;
  let closed: Error | undefined;
  let rejectRead: ((err: Error) => void) | undefined;
  const waiting = Promise.withResolvers<void>();
  const close = vi.fn(() => {
    closed = new Error("ws: closed locally");
    rejectRead?.(closed);
  });
  // What the dialer sends once the Noise exchange is complete.
  const after: Bytes[] = [];
  const path = {
    send: vi.fn((msg: Bytes) => {
      if (!reply) {
        header = msg.slice(0, 2);
        reply = hs.readMessage(msg.subarray(2)).then(() => hs.writeMessage(second));
      } else if (request) {
        after.push(msg);
      } else {
        reply = hs.readMessage(msg).then((payload) => {
          request = payload;
          return payload;
        });
      }
    }),
    read: vi.fn(async () => {
      const msg = await reply;
      if (!hs.done) return msg;
      if (closed) throw closed;
      if (confirmation !== undefined) {
        const ack = confirmation;
        confirmation = undefined;
        return hs.ciphers().send.encryptWithAd(empty, ack);
      }
      return new Promise<Bytes>((_, reject) => {
        rejectRead = reject;
        waiting.resolve();
      });
    }),
    close,
  } satisfies Pick<WsPath, "send" | "read" | "close">;
  vi.spyOn(WsPath, "open").mockResolvedValue(path as unknown as WsPath);
  return {
    opts: {
      name: "Test browser",
      app: TEST_APP,
      network,
      ...(!knock && { secret }),
      keypair: dialer ?? (await generateKeypair()),
      remote: keypair.publicKey,
      limits: { ...defaultLimits, handshakeTimeoutMs: 10, pairTimeoutMs: 50, pairKeepAliveMs: 40 },
    },
    request: () => fromBinary(PairRequestSchema, request!),
    header: () => header,
    after,
    close,
    waiting: waiting.promise,
    deny: () => rejectRead?.(new Error("ws: closed")),
  };
}

test("pairing shows its code and replaces the handshake deadline while waiting for admission", async () => {
  const { opts, close, waiting } = await responder();
  const shown = Promise.withResolvers<string>();
  vi.useFakeTimers();
  const pending = pair(url, { ...opts, onCode: shown.resolve });
  const rejected = expect(pending).rejects.toThrow(/pairing.*confirmation timed out/);
  expect(await shown.promise).toMatch(/^\d{6}$/);
  await waiting;
  await vi.advanceTimersByTimeAsync(opts.limits.handshakeTimeoutMs);
  expect(close).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(opts.limits.pairTimeoutMs - opts.limits.handshakeTimeoutMs);
  await rejected;
  expect(close).toHaveBeenCalled();
  expect(vi.getTimerCount()).toBe(0);
});

test("a waiting pairing tells the Node it is still there until it ends", async () => {
  const { opts, waiting, deny, after } = await responder();
  const limits = { ...opts.limits, pairKeepAliveMs: 10 };
  vi.useFakeTimers();
  const rejected = expect(pair(url, { ...opts, limits })).rejects.toThrow(/pairing/);
  await waiting;
  await vi.advanceTimersByTimeAsync(35);
  expect(after).toEqual([empty, empty, empty]);
  deny();
  await rejected;
  expect(vi.getTimerCount()).toBe(0);
});

test("a pairing denial closes the path and rejects", async () => {
  const { opts, close, waiting, deny } = await responder();
  const shown = Promise.withResolvers<string>();
  vi.useFakeTimers();
  const pending = pair(url, { ...opts, onCode: shown.resolve });
  const rejected = expect(pending).rejects.toThrow(/pairing.*ws: closed/);
  await shown.promise;
  await waiting;
  deny();
  await rejected;
  expect(close).toHaveBeenCalledOnce();
  expect(vi.getTimerCount()).toBe(0);
});

test("a throwing code callback closes the pairing path", async () => {
  const { opts, close } = await responder();
  vi.useFakeTimers();
  await expect(
    pair(url, {
      ...opts,
      onCode: () => {
        throw new Error("cannot show code");
      },
    }),
  ).rejects.toThrow(/pairing.*cannot show code/);
  expect(close).toHaveBeenCalledOnce();
  expect(vi.getTimerCount()).toBe(0);
});

test.each(["", "x".repeat(65), "é".repeat(33), "bad\nname", "bad\u0085name", "\ud800"])(
  "refuses invalid device name %j before opening a path",
  async (name) => {
    const { opts } = await responder();
    await expect(pair(url, { ...opts, name })).rejects.toThrow(/device name/);
    expect(WsPath.open).not.toHaveBeenCalled();
  },
);

test("refuses pairing data beyond MAX_PAIR_DATA before opening a path", async () => {
  const { opts } = await responder();
  await expect(pair(url, { ...opts, data: new Uint8Array(MAX_PAIR_DATA + 1) })).rejects.toThrow(
    /at most 1024 bytes/,
  );
  expect(WsPath.open).not.toHaveBeenCalled();
});

test.each([false, true])("brings data with an invite or a knock (knock %s)", async (knock) => {
  const f = await fixture();
  vi.spyOn(Date, "now").mockReturnValue(now);
  const credentials = [f.genesis, memberOf(f, f.keypair.publicKey)];
  const ack = toBinary(PairAcceptedSchema, create(PairAcceptedSchema, { credentials }));
  const { opts, request, header } = await responder(ack, empty, {
    network: f.network,
    dialer: f.keypair,
    knock,
  });
  const data = new Uint8Array(MAX_PAIR_DATA).fill(5);
  // Real timers here: the short test limits would race a loaded machine.
  const result = await pair(url, { ...opts, data, limits: defaultLimits });
  expect(header()).toEqual(Uint8Array.of(1, knock ? 3 : 2));
  expect(request()).toMatchObject({ kind: PairKind.DEVICE, data });
  // This responder serves no roster sync: the records are the credentials.
  expect(result.records).toEqual(credentials);
});

test.each(["x".repeat(64), "é".repeat(32)])(
  "sends a DEVICE request with a 64-byte name",
  async (name) => {
    const f = await fixture();
    vi.spyOn(Date, "now").mockReturnValue(now);
    const credentials = [f.genesis, memberOf(f, f.keypair.publicKey)];
    const ack = toBinary(PairAcceptedSchema, create(PairAcceptedSchema, { credentials }));
    const { opts, request, after } = await responder(ack, empty, {
      network: f.network,
      dialer: f.keypair,
    });
    // Real timers here: the short test limits would race a loaded machine.
    const result = await pair(url, { ...opts, name, limits: defaultLimits });
    expect(request()).toMatchObject({ kind: PairKind.DEVICE, name, signingKey: empty });
    expect(after).toEqual([Uint8Array.of(1)]);
    expect(result.credentials).toEqual(credentials);
  },
);

// memberOf is a member record admitting key to f's Network.
function memberOf(f: Awaited<ReturnType<typeof fixture>>, key: Bytes) {
  return record(f.network, f.signer, {
    kind: RecordKind.MEMBER,
    subjectNoiseKey: key,
    expiresMs: BigInt(now + 60_000),
    name: "Synthetic phone",
  });
}

test("refuses pairing credentials that do not admit this device as a member", async () => {
  const f = await fixture();
  const other = await generateKeypair();
  const cases: [string, Uint8Array[]][] = [
    ["none", []],
    ["too many", Array.from({ length: 17 }, () => f.genesis)],
    ["not a record", [Uint8Array.of(1)]],
    ["another device's", [f.genesis, memberOf(f, other.publicKey)]],
    ["no chain", [memberOf(f, f.keypair.publicKey)]],
    ["an owner's", [f.genesis]],
  ];
  for (const [why, credentials] of cases) {
    vi.spyOn(Date, "now").mockReturnValue(now);
    const ack = toBinary(PairAcceptedSchema, create(PairAcceptedSchema, { credentials }));
    const { opts, close } = await responder(ack, empty, { network: f.network, dialer: f.keypair });
    await expect(pair(url, { ...opts, limits: defaultLimits }), why).rejects.toThrow(/credentials/);
    expect(close, why).toHaveBeenCalled();
    vi.restoreAllMocks();
  }
});

test("refuses more than 16 dial credentials locally", async () => {
  const { opts } = await responder();
  const credentials = Array.from({ length: 17 }, () => Uint8Array.of(1));
  await expect(dial(url, { ...opts, credentials })).rejects.toThrow(/too many credentials/);
  expect(WsPath.open).not.toHaveBeenCalled();
  const path = { close: vi.fn(), send: vi.fn() };
  await expect(dialPath(path as unknown as WsPath, { ...opts, credentials })).rejects.toThrow(
    /too many credentials/,
  );
  expect(path.send).not.toHaveBeenCalled();
  expect(path.close).toHaveBeenCalled();
});

test("cancels a pending Noise handshake and closes only its path", async () => {
  const keypair = await generateKeypair();
  const controller = new AbortController();
  let rejectRead: (error: Error) => void = () => {};
  const reading = Promise.withResolvers<void>();
  const path = {
    send: vi.fn(),
    read: () =>
      new Promise<Bytes>((_, reject) => {
        rejectRead = reject;
        reading.resolve();
      }),
    close: vi.fn(() => rejectRead(new Error("path closed"))),
  };
  vi.useFakeTimers();
  const pending = dialPath(path as unknown as WsPath, {
    app: TEST_APP,
    network: new Uint8Array(32),
    keypair,
    remote: keypair.publicKey,
    signal: controller.signal,
  });
  const rejected = expect(pending).rejects.toThrow("path closed");
  await reading.promise;
  controller.abort();
  await rejected;
  expect(path.close).toHaveBeenCalled();
  expect(vi.getTimerCount()).toBe(0);
});

test("pairing refuses a second message that carries anything", async () => {
  const { opts } = await responder(undefined, Uint8Array.of(1));
  await expect(pair(url, opts)).rejects.toThrow(/payload in message 2/);
});

test("dialing refuses a second IK message that carries anything but its features", async () => {
  for (const [second, compression, refused] of [
    [empty, undefined, undefined],
    // Dialers always state FEATURE_ROSTER_V2, so message 2 is decoded as a HandshakeReply.
    [Uint8Array.of(1), undefined, /malformed/],
    // A dialer stating features takes a HandshakeReply, and only one.
    [empty, deflate, undefined],
    [Uint8Array.of(8, 1), deflate, undefined],
    [Uint8Array.of(1), deflate, /malformed/],
  ] as const) {
    const network = new Uint8Array(32).fill(3);
    const server = await generateKeypair();
    const hs = await Handshake.create({
      pattern: "IK",
      initiator: false,
      prologue: prologue(TEST_APP, network, 1),
      static: server,
    });
    let reply: Promise<Bytes> | undefined;
    const path = {
      send: vi.fn((msg: Bytes) => {
        reply ??= hs.readMessage(msg.subarray(2)).then(() => hs.writeMessage(second));
      }),
      read: vi.fn(async () => {
        if (!reply) throw new Error("no message");
        const msg = await reply;
        reply = new Promise(() => {});
        return msg;
      }),
      close: vi.fn(),
    } satisfies Pick<WsPath, "send" | "read" | "close">;
    vi.spyOn(WsPath, "open").mockResolvedValue(path as unknown as WsPath);
    const dialing = dial(url, {
      app: TEST_APP,
      network,
      keypair: await generateKeypair(),
      remote: server.publicKey,
      ...(compression && { compression }),
    });
    if (!refused) (await dialing).close();
    else await expect(dialing).rejects.toThrow(refused);
    vi.restoreAllMocks();
  }
});

test("takes zero limits as their defaults and refuses ones that cannot work", async () => {
  const zero = Object.fromEntries(
    Object.keys(defaultLimits).map((k) => [k, 0]),
  ) as unknown as typeof defaultLimits;
  expect(limitsOf({ limits: zero })).toEqual(defaultLimits);
  const widest = { ...defaultLimits, streamWindow: 16 << 20, connWindow: 64 << 20 };
  expect(limitsOf({ limits: widest })).toEqual(widest);
  for (const bad of [
    { maxStreams: -1 },
    { handshakeTimeoutMs: Number.NaN },
    { acceptBacklog: 1.5 },
    { keepAliveMs: 10_000, idleTimeoutMs: 10_000 },
    { pairKeepAliveMs: 200_000 },
    { streamWindow: (1 << 20) - 1 },
    { streamWindow: (16 << 20) + 1 },
    { connWindow: (4 << 20) - 1 },
    { connWindow: (64 << 20) + 1 },
    { writeQueue: -1 },
  ])
    expect(() => limitsOf({ limits: { ...defaultLimits, ...bad } }), JSON.stringify(bad)).toThrow(
      RangeError,
    );
  const { opts } = await responder();
  await expect(
    dial(url, { ...opts, limits: { ...defaultLimits, maxStreams: -1 } }),
  ).rejects.toThrow(RangeError);
});

test("dials only URLs keywire takes", async () => {
  const { opts } = await responder();
  for (const bad of ["http://127.0.0.1:1/", "ws://Example.com/", "ws://example.com/?x"]) {
    await expect(dial(bad, opts), bad).rejects.toThrow(/not a ws or wss URL/);
    await expect(pair(bad, opts), bad).rejects.toThrow(/not a ws or wss URL/);
  }
  expect(WsPath.open).not.toHaveBeenCalled();
});

test("an abort while the Node decides ends the pairing with the signal's reason", async () => {
  const { opts, close, waiting } = await responder();
  const ctl = new AbortController();
  const pending = pair(url, { ...opts, limits: defaultLimits, signal: ctl.signal });
  await waiting;
  const reason = new Error("the user gave up");
  ctl.abort(reason);
  await expect(pending).rejects.toBe(reason);
  expect(close).toHaveBeenCalled();
});

test("an abort before the pairing starts opens no path", async () => {
  const { opts } = await responder();
  const ctl = new AbortController();
  ctl.abort(new Error("never mind"));
  await expect(pair(url, { ...opts, signal: ctl.signal })).rejects.toThrow("never mind");
});

test("an abort once the Node accepted keeps the pairing", async () => {
  const f = await fixture();
  vi.spyOn(Date, "now").mockReturnValue(now);
  const credentials = [f.genesis, memberOf(f, f.keypair.publicKey)];
  const ack = toBinary(PairAcceptedSchema, create(PairAcceptedSchema, { credentials }));
  const { opts, after } = await responder(ack, empty, { network: f.network, dialer: f.keypair });
  const ctl = new AbortController();
  // The pull starts as PAIR_DONE goes out: the abort lands on the pull.
  const pending = pair(url, { ...opts, limits: defaultLimits, signal: ctl.signal });
  await vi.waitFor(() => expect(after.length).toBeGreaterThan(0));
  ctl.abort(new Error("too late"));
  const result = await pending;
  expect(result.credentials).toEqual(credentials);
  expect(result.records).toEqual(credentials);
});
