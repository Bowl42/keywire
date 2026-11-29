import { create, toBinary } from "@bufbuild/protobuf";
import { relayPrologue } from "../conn.ts";
import {
  type RelayHello,
  RelayHelloSchema,
  RelayWelcomeSchema,
} from "../gen/keywire/v1/relay_pb.ts";
import { equalBytes } from "../guest/equal-bytes.ts";
import type { MsgPath } from "../msg-path.ts";
import type { Bytes, Keypair } from "../noise/crypto.ts";
import { Handshake } from "../noise/handshake.ts";
import { decode } from "../strict-proto.ts";

const WIRE_VERSION = 1;
const PATTERN_RELAY = 4;
// version | pattern | network id, then the first XX message.
const HEADER = 2 + 32;

export interface RelayHandshake {
  hs: Handshake;
  hello: RelayHello;
  // binding is the handshake hash after the second message.
  binding: Uint8Array;
}

// relayHandshake answers a dial that names network, in its URL and its
// first message alike, with an empty welcome; anything else gets no reply
// at all. keepKeys lets the session be saved.
export async function relayHandshake(
  path: MsgPath,
  network: Bytes,
  keypair: Keypair,
  keepKeys = false,
): Promise<RelayHandshake> {
  const first = await path.read();
  if (
    first.length < HEADER ||
    first[0] !== WIRE_VERSION ||
    first[1] !== PATTERN_RELAY ||
    !equalBytes(first.subarray(2, HEADER), network)
  )
    throw new Error("keywire: relay handshake refused");
  const hs = await Handshake.create({
    pattern: "XX",
    initiator: false,
    prologue: relayPrologue(network, PATTERN_RELAY),
    static: keypair,
    keepKeys,
  });
  if ((await hs.readMessage(first.subarray(HEADER))).length !== 0)
    throw new Error("keywire: relay handshake refused");
  const welcome = toBinary(RelayWelcomeSchema, create(RelayWelcomeSchema));
  path.send(await hs.writeMessage(welcome));
  const binding = hs.binding;
  const hello = decode(RelayHelloSchema, await hs.readMessage(await path.read()));
  return { hs, hello, binding };
}
