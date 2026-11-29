import { fromBinary } from "@bufbuild/protobuf";
import { ed25519 } from "@noble/curves/ed25519.js";
import { concatBytes } from "@noble/hashes/utils.js";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { Conn, defaultLimits, registerService, relayPrologue } from "./conn.ts";
import { FramedStream } from "./framed-stream.ts";
import { ForwardStatus } from "./gen/keywire/v1/forward_pb.ts";
import { TokenKind } from "./gen/keywire/v1/guest_pb.ts";
import { RelayHelloSchema } from "./gen/keywire/v1/relay_pb.ts";
import { guestRelayHello } from "./guest/relay-hello.ts";
import { bytes, fixture, now } from "./guest/test-fixture.ts";
import { acceptGuest, paths } from "./guest/test-path.ts";
import { guestHello } from "./guest.ts";
import { dialGuestRelay } from "./guest-relay.ts";
import { STREAM_WINDOW } from "./mux/frame.ts";
import { generateKeypair } from "./noise/crypto.ts";
import { Handshake } from "./noise/handshake.ts";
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

describe.each(backends)("%s guest relay", (_name, backend) => {
  useBackend(backend);

  test.each([
    { kind: TokenKind.SHARE, anonymous: false },
    { kind: TokenKind.INVITE, anonymous: false },
    { kind: TokenKind.SHARE, anonymous: true },
    { kind: TokenKind.INVITE, anonymous: true },
  ])(
    "XX authorizes $kind (anonymous: $anonymous), then forwards only to its Node for pattern 5",
    async ({ kind, anonymous }) => {
      const f = await fixture();
      const identity = anonymous ? f.keypair.publicKey : f.guestNetwork;
      const token = f.token(kind, kind === TokenKind.SHARE ? { anonymous, grantee: identity } : {});
      const opts = anonymous
        ? {
            app: TEST_APP,
            network: f.network,
            remote: f.remote.publicKey,
            keypair: f.keypair,
            anonymous: true as const,
          }
        : f.opts;
      const { local, remote } = await paths(cleanup);
      vi.spyOn(WsPath, "open").mockResolvedValue(local as unknown as WsPath);
      const hs = await Handshake.create({
        pattern: "XX",
        initiator: false,
        static: await generateKeypair(),
        prologue: relayPrologue(f.network, 4),
      });
      const serving = Promise.withResolvers<Awaited<ReturnType<typeof acceptGuest>>>();
      const relaying = (async () => {
        const first = await remote.read();
        expect(first.subarray(0, 34)).toEqual(concatBytes(Uint8Array.of(1, 4), f.network));
        await hs.readMessage(first.subarray(34));
        remote.send(await hs.writeMessage(new Uint8Array(0)));
        const binding = hs.binding;
        const hello = fromBinary(RelayHelloSchema, await hs.readMessage(await remote.read()));
        const conn = new Conn(remote, hs, hs.remoteStatic!, defaultLimits, false);
        cleanup.push(conn);
        registerService(conn, 2, (stream) => {
          void (async () => {
            expect(await stream.read()).toEqual(f.nodeId);
            await stream.write(Uint8Array.of(ForwardStatus.OK));
            return acceptGuest(new FramedStream(stream), f, cleanup);
          })().then(serving.resolve, serving.reject);
        });
        return { conn, hello, binding };
      })();
      const conn = await dialGuestRelay("wss://relay.test", {
        ...opts,
        token,
        ...(kind === TokenKind.INVITE ? { inviteSeed: f.inviteSeed } : {}),
      });
      cleanup.push(conn);
      const relay = await relaying;
      const target = await serving.promise;
      expect(relay.hello.records).toEqual([]);
      expect(relay.hello.guest!.records).toEqual(
        anonymous ? [] : f.opts.roster.credentials(f.keypair.publicKey, now),
      );
      expect(relay.hello.guest!.network).toEqual(anonymous ? new Uint8Array() : f.guestNetwork);
      if (kind === TokenKind.SHARE) {
        expect(relay.hello.guest!.share).toEqual(tokenWire(token));
        expect(relay.hello.invite).toBeUndefined();
        expect(relay.hello.inviteSignature).toHaveLength(0);
        const stream = conn.openStream();
        const received = await target.conn.acceptStream();
        const size = STREAM_WINDOW + 17;
        const sent = stream.write(bytes(42, size));
        let count = 0;
        while (count < size) {
          const chunk = await received.read();
          expect(chunk!.every((b) => b === 42)).toBe(true);
          count += chunk!.length;
        }
        expect(count).toBe(size);
        await sent;
      } else {
        expect(relay.hello.guest!.share).toBeUndefined();
        expect(relay.hello.invite).toEqual(tokenWire(token));
        expect(target.hello.share).toBeUndefined();
        const signed = concatBytes(
          new TextEncoder().encode("keywire invite relay v1\x00"),
          relay.binding,
          identity,
        );
        expect(relay.hello.inviteSignature).toEqual(ed25519.sign(signed, f.inviteSeed));
        expect(
          ed25519.verify(
            relay.hello.inviteSignature,
            concatBytes(
              new TextEncoder().encode("keywire invite relay v1\x00"),
              relay.binding,
              anonymous ? f.guestNetwork : f.keypair.publicKey,
            ),
            ed25519.getPublicKey(f.inviteSeed),
          ),
        ).toBe(false);
        const otherHash = concatBytes(
          new TextEncoder().encode("keywire invite relay v1\x00"),
          bytes(99),
          identity,
        );
        expect(
          ed25519.verify(
            relay.hello.inviteSignature,
            otherHash,
            ed25519.getPublicKey(f.inviteSeed),
          ),
        ).toBe(false);
      }
      conn.close();
      await expect(relay.conn.closed).resolves.toBeInstanceOf(Error);
    },
  );
});

test("relay authorization modes are mutually exclusive and rejected before opening a socket", async () => {
  const f = await fixture();
  const open = vi.spyOn(WsPath, "open");
  for (const opts of [
    { token: f.token(TokenKind.SHARE), inviteSeed: f.inviteSeed },
    { token: f.token(TokenKind.INVITE) },
    { token: f.token(TokenKind.INVITE), inviteSeed: bytes(99) },
    { token: f.token(TokenKind.SHARE, { grantee: bytes(99) }) },
  ])
    await expect(dialGuestRelay("wss://relay.test", { ...f.opts, ...opts })).rejects.toThrow();
  expect(open).not.toHaveBeenCalled();
  const hello = guestHello({ ...f.opts, share: f.token(TokenKind.SHARE) });
  expect(() =>
    guestRelayHello(
      hello,
      f.token(TokenKind.INVITE),
      f.network,
      f.remote.publicKey,
      bytes(99),
      f.inviteSeed,
    ),
  ).toThrow();
});
