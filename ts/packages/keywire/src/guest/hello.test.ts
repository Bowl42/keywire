import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { hexToBytes as h } from "@noble/hashes/utils.js";
import { afterEach, describe, expect, test, vi } from "vitest";
import vectors from "../../../../../testdata/vectors/guest/hello.json";
import { FEATURE_GENESIS_RETIRE } from "../conn.ts";
import { GuestHelloSchema, TokenSchema } from "../gen/keywire/v1/guest_pb.ts";
import { guestHello } from "../guest.ts";
import { keypairFromPrivate } from "../noise/testutil.ts";
import { Roster } from "../roster/state.ts";
import { TEST_APP } from "../test-app.ts";
import { checkGuestHello } from "./hello.ts";

afterEach(() => vi.restoreAllMocks());

describe("Go guest hello vectors", () => {
  for (const v of vectors) {
    test(v.name, () => {
      const hello = fromBinary(GuestHelloSchema, h(v.guest_hello));
      const check = () =>
        checkGuestHello(
          hello,
          h(v.serving_network),
          h(v.remote_static),
          h(v.serving_node_key),
          v.now_ms,
        );
      if (v.accepted) expect(check).not.toThrow();
      else expect(check).toThrow();
    });
  }
});

test("the device's own roster produces the exact Go hello bytes", async () => {
  const raw = new Uint8Array(32);
  raw[1] = 22;
  const keypair = await keypairFromPrivate(raw);
  for (const v of vectors.filter((v) => v.accepted)) {
    vi.spyOn(Date, "now").mockReturnValue(v.now_ms);
    const hello = fromBinary(GuestHelloSchema, h(v.guest_hello));
    const opts = {
      app: TEST_APP,
      network: h(v.serving_network),
      guestNetwork: hello.network,
      keypair,
      remote: h(v.serving_node_key),
      roster: Roster.open(hello.network, hello.records, v.now_ms),
      ...(hello.share
        ? {
            share: toBinary(TokenSchema, hello.share),
          }
        : {}),
    };
    // The vectors carry no features; a guest states genesis-retire
    // records, and stream encodings with a codec.
    const ours = guestHello(opts);
    expect(ours.features).toBe(FEATURE_GENESIS_RETIRE);
    ours.features = 0n;
    expect(toBinary(GuestHelloSchema, ours)).toEqual(h(v.guest_hello));
  }
});

test("anonymous hello rejects any records", () => {
  expect(() =>
    checkGuestHello(
      create(GuestHelloSchema, { records: [new Uint8Array(1)] }),
      new Uint8Array(32),
      new Uint8Array(32),
      new Uint8Array(32),
      0,
    ),
  ).toThrow();
});
