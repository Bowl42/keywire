import { ed25519 } from "@noble/curves/ed25519.js";
import { afterEach, expect, test } from "vitest";
import { acceptPath, type Conn, dialPath, openServiceStream } from "./conn.ts";
import { FramedStream } from "./framed-stream.ts";
import { RecordKind } from "./gen/keywire/v1/roster_pb.ts";
import { bytes, record } from "./guest/test-fixture.ts";
import { testPair } from "./mux/test-pair.ts";
import { generateKeypair, type Keypair } from "./noise/crypto.ts";
import { networkID } from "./roster/envelope.ts";
import { Roster } from "./roster/state.ts";
import { MAX_RTC_SETUPS, serveRtc } from "./rtc.ts";
import { TEST_APP } from "./test-app.ts";

const opened: { close(): void }[] = [];
afterEach(() => {
  for (const c of opened.splice(0)) c.close();
});

const signer = bytes(1);
const network = networkID(ed25519.getPublicKey(signer)).slice();

async function members() {
  const now = Date.now();
  const node = await generateKeypair();
  const [offerer, answerer] = [await generateKeypair(), await generateKeypair()];
  const member = (key: Uint8Array) =>
    record(network, signer, {
      kind: RecordKind.MEMBER,
      seq: BigInt(now - 1000),
      subjectNoiseKey: key,
      expiresMs: BigInt(now + 60_000),
      name: "Member",
    });
  const genesis = record(network, signer, {
    kind: RecordKind.OWNER_ADD,
    seq: BigInt(now - 1000),
    subjectSigningKey: ed25519.getPublicKey(signer),
    subjectNoiseKey: node.publicKey,
    nodeId: bytes(6, 16),
    name: "Node",
  });
  const roster = Roster.open(
    network,
    [genesis, member(offerer.publicKey), member(answerer.publicKey)],
    now,
  );
  // connect connects keypair to the answerer, which admits it by roster.
  const connect = async (keypair: Keypair, credentials: Uint8Array[] = []) => {
    const mux = testPair();
    opened.push(...mux);
    const stream = mux[0].openStream();
    const paths = [new FramedStream(stream), new FramedStream(await mux[1].acceptStream())];
    const [carrier, carried] = await Promise.all([
      dialPath(paths[0]!, {
        app: TEST_APP,
        network,
        keypair,
        remote: answerer.publicKey,
        credentials,
      }),
      acceptPath(paths[1]!, { app: TEST_APP, network, keypair: answerer, roster }),
    ]);
    opened.push(carrier, carried);
    return [carrier, carried] as const;
  };
  const answering =
    (setups = { active: 0 }) =>
    () => ({
      app: TEST_APP,
      network,
      keypair: answerer,
      roster,
      setups,
    });
  return { offerer, connect, answering };
}

// offer sends an offer of its own on service 7 and reads the reply.
async function offer(carrier: Conn): Promise<Uint8Array> {
  const pc = new RTCPeerConnection();
  opened.push(pc);
  pc.createDataChannel("keywire", { negotiated: true, id: 0 });
  await pc.setLocalDescription(await pc.createOffer());
  const signaling = new FramedStream(openServiceStream(carrier, 7));
  signaling.send(new TextEncoder().encode(pc.localDescription!.sdp));
  return signaling.read();
}

// Browsers in these tests reach each other's host candidates only by
// mDNS names they do not resolve, so the path itself does not open: the
// answer is what is checked.
test.skipIf(typeof RTCPeerConnection === "undefined")(
  "a member answers another member's offer",
  async () => {
    const { offerer, connect, answering } = await members();
    const [carrier, carried] = await connect(offerer);
    serveRtc(carried, answering(), () => {});
    const answer = new TextDecoder().decode(await offer(carrier));
    expect(answer).toMatch(/^v=0/);
    expect(answer).toContain("a=sctp-port");
  },
  20_000,
);

test("refuses offers where there is no WebRTC, past the bound, and from a device not admitted", async () => {
  const { offerer, connect, answering } = await members();
  const [carrier, carried] = await connect(offerer);
  const setups = { active: MAX_RTC_SETUPS };
  serveRtc(carried, answering(setups), () => {});
  // Past the bound, or with no WebRTC at all, the stream is reset.
  await expect(openServiceStream(carrier, 7).read()).rejects.toMatchObject({ remote: true });
  if (typeof RTCPeerConnection === "undefined") return;
  setups.active = 0;
  const [other, otherCarried] = await connect(offerer);
  serveRtc(
    otherCarried,
    () => ({ ...answering()(), roster: Roster.open(network, [], Date.now()) }),
    () => {},
  );
  await expect(openServiceStream(other, 7).read()).rejects.toMatchObject({ remote: true });
});
