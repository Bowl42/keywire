import { createRegistry } from "@bufbuild/protobuf";
import { hexToBytes } from "@noble/hashes/utils.js";
import { expect, test } from "vitest";
import vectors from "../../../../testdata/vectors/proto/messages.json";
import { file_keywire_state_v1_state } from "./gen/keywire/state/v1/state_pb.ts";
import { file_keywire_v1_guest } from "./gen/keywire/v1/guest_pb.ts";
import { file_keywire_v1_relay } from "./gen/keywire/v1/relay_pb.ts";
import { decode } from "./strict-proto.ts";

const registry = createRegistry(
  file_keywire_v1_guest,
  file_keywire_v1_relay,
  file_keywire_state_v1_state,
);

function decodeVector(v: { message: string; hex: string }) {
  const schema = registry.getMessage(v.message);
  if (!schema) throw new Error(`no message ${v.message}`);
  return decode(schema, hexToBytes(v.hex));
}

test("decodes the shared valid messages", () => {
  for (const v of vectors.valid) expect(() => decodeVector(v), `${v.hex}: ${v.why}`).not.toThrow();
});

test("refuses the shared malformed messages", () => {
  for (const v of vectors.refuse) expect(() => decodeVector(v), `${v.hex}: ${v.why}`).toThrow();
});
