import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { ed25519 } from "@noble/curves/ed25519.js";
import { concatBytes } from "@noble/hashes/utils.js";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { deflate } from "./compress/index.ts";
import { type Conn, openServiceStream, registerService } from "./conn.ts";
import {
  GuestHelloSchema,
  GuestReplySchema,
  InviteAcceptedSchema,
  InviteAcceptSchema,
  InviteStatus,
  TokenKind,
} from "./gen/keywire/v1/guest_pb.ts";
import { inviteMessage } from "./guest/hello.ts";
import { InviteFrames } from "./guest/invite-frame.ts";
import { bytes, fixture, now } from "./guest/test-fixture.ts";
import { acceptGuest, paths } from "./guest/test-path.ts";
import { dialGuest, dialGuestPath, guestHello } from "./guest.ts";
import { KeywireError, MAX_INVITE_DATA, MAX_NAME_RECORDS, verifyToken } from "./index.ts";
import type { Stream } from "./mux/stream.ts";
import { backends, useBackend } from "./noise/testutil.ts";
import { TEST_APP } from "./test-app.ts";
import { tokenWire } from "./token.ts";
import { WsPath } from "./ws.ts";

const cleanup: { close(): void }[] = [];
beforeEach(() => vi.spyOn(Date, "now").mockReturnValue(now));
afterEach(() => {
  for (const c of cleanup.splice(0)) c.close();
  vi.restoreAllMocks();
});

describe.each(backends)("%s guest", (_name, backend) => {
  useBackend(backend);

  async function connect(shared = false) {
    const f = await fixture();
    const { local, remote } = await paths(cleanup);
    vi.spyOn(WsPath, "open").mockResolvedValue(local as unknown as WsPath);
    const accepted = acceptGuest(remote, f, cleanup);
    const opts = shared ? { ...f.opts, share: f.token(TokenKind.SHARE) } : f.opts;
    const conn = await dialGuest("wss://synthetic.test", opts);
    cleanup.push(conn);
    return { ...f, conn, peer: await accepted };
  }

  test("pattern 5 carries the member's credentials and share under the serving prologue", async () => {
    const f = await connect(true);
    expect(f.peer.hello.network).toEqual(f.guestNetwork);
    expect(f.peer.hello.records).toEqual(f.opts.roster.credentials(f.keypair.publicKey, now));
    expect(f.peer.hello.share).toEqual(tokenWire(f.token(TokenKind.SHARE)));
    expect(f.conn.peer).toEqual(f.remote.publicKey);
    const protocolConnection: Conn = f.conn;
    const stream = protocolConnection.openStream();
    const received = await f.peer.conn.acceptStream();
    await stream.write(bytes(42, 100));
    expect(await received.read()).toEqual(bytes(42, 100));
    // A guest has no roster or forwarding service, even with a share.
    const forbidden = openServiceStream(f.peer.conn, 1);
    await expect(forbidden.read()).rejects.toMatchObject({ remote: true });
    for (const service of [1, 2, 3])
      expect(() => openServiceStream(protocolConnection, service)).toThrow(/guest connection/);
    expect(() => registerService(protocolConnection, 1, () => {})).toThrow(/guest connection/);
    expect(f.opts.roster.records()).toHaveLength(2);
  });

  test("invite redemption signs this connection's hash and G, returns a verified share, and stays invite-only", async () => {
    const f = await connect();
    const request = Promise.withResolvers<Uint8Array>();
    registerService(f.peer.conn, 4, (stream) => {
      void (async () => {
        const frames = new InviteFrames(stream);
        const body = await frames.read();
        request.resolve(body);
        await frames.write(
          toBinary(
            InviteAcceptedSchema,
            create(InviteAcceptedSchema, {
              status: InviteStatus.ACCEPTED,
              share: tokenWire(f.token(TokenKind.SHARE)),
            }),
          ),
        );
      })().catch(request.reject);
    });
    const data = bytes(5, MAX_INVITE_DATA);
    // Data over the limit is refused before anything is sent or the attempt spent.
    await expect(
      f.conn.acceptInvite(f.token(TokenKind.INVITE), f.inviteSeed, {
        data: bytes(5, MAX_INVITE_DATA + 1),
      }),
    ).rejects.toMatchObject({ code: "refused" });
    const redeemed = await f.conn.acceptInvite(f.token(TokenKind.INVITE), f.inviteSeed, { data });
    expect(verifyToken(redeemed, f.network, now).grantee).toEqual(f.guestNetwork);
    const sent = fromBinary(InviteAcceptSchema, await request.promise);
    expect(sent.data).toEqual(data);
    const expected = concatBytes(
      new TextEncoder().encode("keywire invite v1\x00"),
      f.peer.hs.hash,
      f.guestNetwork,
    );
    expect(sent.signature).toEqual(ed25519.sign(expected, f.inviteSeed));
    expect(
      ed25519.verify(
        sent.signature,
        inviteMessage("keywire invite v1", bytes(99), f.guestNetwork),
        ed25519.getPublicKey(f.inviteSeed),
      ),
    ).toBe(false);
    expect(() => f.conn.openStream()).toThrow(KeywireError);
    await expect(
      f.conn.acceptInvite(f.token(TokenKind.INVITE), f.inviteSeed),
    ).rejects.toMatchObject({ code: "refused" });
  });

  test("anonymous hello has no roster and redemption binds the Noise key, not a Network", async () => {
    const f = await fixture();
    const opts = {
      app: TEST_APP,
      network: f.network,
      remote: f.remote.publicKey,
      keypair: f.keypair,
      anonymous: true as const,
    };
    // Only its features: genesis-retire records, and stream encodings with
    // a codec registered.
    expect(toBinary(GuestHelloSchema, guestHello(opts))).toEqual(Uint8Array.of(0x20, 4));
    expect(toBinary(GuestHelloSchema, guestHello({ ...opts, compression: deflate }))).toEqual(
      Uint8Array.of(0x20, 5),
    );
    const share = f.token(TokenKind.SHARE, { anonymous: true, grantee: f.keypair.publicKey });
    expect(guestHello({ ...opts, share }).records).toEqual([]);
    for (const wrong of [
      f.token(TokenKind.SHARE),
      f.token(TokenKind.SHARE, { grantee: f.keypair.publicKey }),
      f.token(TokenKind.SHARE, { anonymous: true, grantee: bytes(99) }),
    ])
      expect(() => guestHello({ ...opts, share: wrong })).toThrow();
    expect(() => guestHello({ ...f.opts, share })).toThrow();
    expect(() =>
      guestHello({ ...f.opts, share: f.token(TokenKind.SHARE, { anonymous: true }) }),
    ).toThrow();

    const pair = await paths(cleanup);
    const accepting = acceptGuest(pair.remote, f, cleanup);
    const conn = await dialGuestPath(pair.local, opts);
    cleanup.push(conn);
    const peer = await accepting;
    const request = Promise.withResolvers<Uint8Array>();
    registerService(peer.conn, 4, (stream) => {
      void (async () => {
        const frames = new InviteFrames(stream);
        request.resolve(await frames.read());
        await frames.write(
          toBinary(
            InviteAcceptedSchema,
            create(InviteAcceptedSchema, {
              status: InviteStatus.ACCEPTED,
              share: tokenWire(share),
            }),
          ),
        );
      })().catch(request.reject);
    });
    expect(
      await conn.acceptInvite(f.token(TokenKind.INVITE), f.inviteSeed, {
        data: bytes(6, MAX_INVITE_DATA),
      }),
    ).toEqual(share);
    const sent = fromBinary(InviteAcceptSchema, await request.promise);
    expect(sent.data).toEqual(bytes(6, MAX_INVITE_DATA));
    const key = ed25519.getPublicKey(f.inviteSeed);
    expect(
      ed25519.verify(
        sent.signature,
        concatBytes(
          new TextEncoder().encode("keywire invite v1\x00"),
          peer.hs.hash,
          f.keypair.publicKey,
        ),
        key,
      ),
    ).toBe(true);
    expect(
      ed25519.verify(
        sent.signature,
        inviteMessage("keywire invite v1", peer.hs.hash, f.guestNetwork),
        key,
      ),
    ).toBe(false);
  });

  test("anonymous redemption refuses data over the limit before sending", async () => {
    const f = await fixture();
    const pair = await paths(cleanup);
    const accepting = acceptGuest(pair.remote, f, cleanup);
    const conn = await dialGuestPath(pair.local, {
      app: TEST_APP,
      network: f.network,
      remote: f.remote.publicKey,
      keypair: f.keypair,
      anonymous: true,
    });
    cleanup.push(conn);
    const peer = await accepting;
    const opened = vi.fn();
    registerService(peer.conn, 4, opened);
    await expect(
      conn.acceptInvite(f.token(TokenKind.INVITE), f.inviteSeed, {
        data: new Uint8Array(MAX_INVITE_DATA + 1),
      }),
    ).rejects.toMatchObject({ code: "refused" });
    // An anonymous guest has no Network whose name it could prove.
    await expect(
      conn.acceptInvite(f.token(TokenKind.INVITE), f.inviteSeed, { nameRecords: [f.guestGenesis] }),
    ).rejects.toMatchObject({ code: "refused" });
    expect(opened).not.toHaveBeenCalled();
  });

  test("a Network guest sends its name proof, refusing one over the bound before sending", async () => {
    const f = await connect();
    const opened = vi.fn();
    registerService(f.peer.conn, 4, opened);
    await expect(
      f.conn.acceptInvite(f.token(TokenKind.INVITE), f.inviteSeed, {
        nameRecords: Array.from({ length: MAX_NAME_RECORDS + 1 }, () => f.guestGenesis),
      }),
    ).rejects.toMatchObject({ code: "refused" });
    expect(opened).not.toHaveBeenCalled();
    const request = Promise.withResolvers<Uint8Array>();
    registerService(f.peer.conn, 4, (stream) => {
      void new InviteFrames(stream).read().then(request.resolve, request.reject);
    });
    void f.conn
      .acceptInvite(f.token(TokenKind.INVITE), f.inviteSeed, { nameRecords: [f.member] })
      .catch(() => {});
    expect(fromBinary(InviteAcceptSchema, await request.promise).nameRecords).toEqual([f.member]);
  });

  test.each([false, true])(
    "redemption refuses a share for the other identity mode (anonymous: %s)",
    async (anonymous) => {
      const f = await fixture();
      const pair = await paths(cleanup);
      const accepting = acceptGuest(pair.remote, f, cleanup);
      const opts = anonymous
        ? {
            app: TEST_APP,
            network: f.network,
            remote: f.remote.publicKey,
            keypair: f.keypair,
            anonymous: true as const,
          }
        : f.opts;
      const conn = await dialGuestPath(pair.local, opts);
      cleanup.push(conn);
      const peer = await accepting;
      registerService(peer.conn, 4, (stream) => {
        void (async () => {
          const frames = new InviteFrames(stream);
          await frames.read();
          await frames.write(
            toBinary(
              InviteAcceptedSchema,
              create(InviteAcceptedSchema, {
                status: InviteStatus.ACCEPTED,
                share: tokenWire(
                  f.token(TokenKind.SHARE, {
                    anonymous: !anonymous,
                    grantee: anonymous ? f.keypair.publicKey : f.guestNetwork,
                  }),
                ),
              }),
            ),
          );
        })().catch(() => stream.reset(1));
      });
      await expect(
        conn.acceptInvite(f.token(TokenKind.INVITE), f.inviteSeed),
      ).rejects.toMatchObject({ code: "refused" });
    },
  );

  test.each([InviteStatus.REFUSED, InviteStatus.BUSY, InviteStatus.ACCEPTED])(
    "redemption rejects status %i or a foreign share with a typed error",
    async (status) => {
      const f = await connect();
      registerService(f.peer.conn, 4, (stream) => {
        void (async () => {
          const frames = new InviteFrames(stream);
          await frames.read();
          await frames.write(
            toBinary(
              InviteAcceptedSchema,
              create(InviteAcceptedSchema, {
                status,
                ...(status === InviteStatus.ACCEPTED
                  ? { share: tokenWire(f.token(TokenKind.SHARE, { grantee: bytes(99) })) }
                  : {}),
              }),
            ),
          );
        })().catch(() => stream.reset(1));
      });
      await expect(
        f.conn.acceptInvite(f.token(TokenKind.INVITE), f.inviteSeed),
      ).rejects.toMatchObject({
        name: "KeywireError",
        code: status === InviteStatus.BUSY ? "busy" : "refused",
      });
    },
  );

  test("a Node's share-ended reply is told apart from a failed handshake", async () => {
    const f = await fixture();
    const opts = { ...f.opts, share: f.token(TokenKind.SHARE) };
    const ended = await paths(cleanup);
    const reply = toBinary(GuestReplySchema, create(GuestReplySchema, { shareEnded: true }));
    void acceptGuest(ended.remote, f, cleanup, reply).catch(() => {});
    await expect(dialGuestPath(ended.local, opts)).rejects.toMatchObject({ code: "share-ended" });
    // A Node that closes without replying may be unreachable, not refusing.
    const silent = await paths(cleanup);
    void silent.remote.read().then(() => silent.remote.close());
    const failed = await dialGuestPath(silent.local, opts).catch((error: unknown) => error);
    expect(failed).toBeInstanceOf(Error);
    expect(failed).not.toBeInstanceOf(KeywireError);
  });

  test("cancellation resets pending redemption and closes a pending guest handshake", async () => {
    const f = await connect();
    const reading = Promise.withResolvers<void>();
    const reset = Promise.withResolvers<unknown>();
    registerService(f.peer.conn, 4, (stream) => {
      void (async () => {
        await new InviteFrames(stream).read();
        reading.resolve();
        await stream.read();
      })().then(reset.resolve, reset.resolve);
    });
    const controller = new AbortController();
    const pending = f.conn.acceptInvite(f.token(TokenKind.INVITE), f.inviteSeed, {
      signal: controller.signal,
    });
    const rejected = expect(pending).rejects.toThrow();
    await reading.promise;
    controller.abort();
    await rejected;
    await expect(reset.promise).resolves.toMatchObject({ remote: true });

    const pair = await paths(cleanup);
    const handshakeController = new AbortController();
    const dialing = dialGuestPath(pair.local, { ...f.opts, signal: handshakeController.signal });
    const failed = expect(dialing).rejects.toThrow();
    await pair.remote.read();
    handshakeController.abort();
    await failed;
  });
});

test("an oversized InviteAccepted is refused before body allocation or reading", async () => {
  const header = new Uint8Array(4);
  new DataView(header.buffer).setUint32(0, 0xffffffff);
  const stream = { read: vi.fn().mockResolvedValueOnce(header) };
  const original = globalThis.Uint8Array;
  const allocations: number[] = [];
  vi.stubGlobal(
    "Uint8Array",
    new Proxy(original, {
      construct(target, args) {
        if (typeof args[0] === "number") {
          allocations.push(args[0]);
          if (args[0] > 65536) throw new Error("oversized allocation attempted");
        }
        return Reflect.construct(target, args);
      },
    }),
  );
  try {
    await expect(new InviteFrames(stream as unknown as Stream).read()).rejects.toMatchObject({
      code: "refused",
    });
    expect(stream.read).toHaveBeenCalledOnce();
    expect(allocations).toEqual([0, 4]);
  } finally {
    vi.unstubAllGlobals();
  }
});
