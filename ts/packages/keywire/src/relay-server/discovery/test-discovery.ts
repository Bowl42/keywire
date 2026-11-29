// A Relay serving discovery in memory, its Nodes, and its lookups asked as
// a host hands them over, for the discovery tests.
import { create, toBinary } from "@bufbuild/protobuf";
import { type Conn, openServiceStream } from "../../conn.ts";
import {
  DiscoveryListingSchema,
  DiscoveryResultSchema,
} from "../../gen/keywire/discovery/v1/discovery_pb.ts";
import type { Stream } from "../../mux/stream.ts";
import { type Bytes, generateKeypair, type Keypair } from "../../noise/crypto.ts";
import { decode } from "../../strict-proto.ts";
import { Relay } from "../relay.ts";
import { DISCOVERY_SERVICE } from "../service.ts";
import { type Cleanup, nodeAt } from "../test-relay.ts";
import type { DiscoveryNode } from "./directory.ts";
import { type DiscoveryStatus, frame } from "./listing.ts";
import type { DiscoveryOptions } from "./options.ts";
import { DiscoveryService } from "./service.ts";

// Listing is a listing as a test gives it.
export interface Listing {
  nearby?: boolean;
  reach?: string;
  reachTtlMs?: number;
  info?: Uint8Array;
  nameRecords?: Uint8Array[];
}

export function encodeListing(l: Listing): Uint8Array<ArrayBuffer> {
  return toBinary(DiscoveryListingSchema, create(DiscoveryListingSchema, l));
}

// Clock is a time a test moves.
export class Clock {
  off = 0;
  readonly now = () => Date.now() + this.off;
  add(ms: number): void {
    this.off += ms;
  }
}

// The timeouts the tests wait for, shortened.
export const TEST_LIMITS = { listingTimeoutMs: 500, bodyTimeoutMs: 300 };

export async function discoveryFixture(cleanup: Cleanup, opts: DiscoveryOptions = {}) {
  const clock = new Clock();
  const d = new DiscoveryService({
    now: clock.now,
    ...opts,
    limits: { ...TEST_LIMITS, ...opts.limits },
  });
  const relay = new Relay({
    keypair: await generateKeypair(),
    services: new Map([[DISCOVERY_SERVICE, d]]),
    clientAddr: (req) => d.clientAddr(req),
  });
  cleanup.push(relay);

  // node registers a Node whose dial came from from, with headers.
  const node = async (
    keypair: Keypair,
    credentials: Uint8Array[],
    network: Bytes,
    from = "127.0.0.1",
    headers: Record<string, string> = {},
  ) => {
    const { conn } = await nodeAt(
      relay,
      network,
      keypair,
      credentials,
      cleanup,
      undefined,
      undefined,
      { remoteAddress: from, headers: new Headers(headers) },
    );
    return conn;
  };

  // ask hands the service a lookup from from.
  const ask = (
    method: string,
    path: string,
    o: { headers?: Record<string, string>; body?: ReadableStream<Uint8Array> | string } = {},
    from = "127.0.0.1",
  ) => d.fetch(request(method, path, o), from);

  const nearby = async (headers: Record<string, string> = {}, from = "127.0.0.1") => {
    const res = await ask("GET", "/nearby", { headers }, from);
    if (res.status !== 200) throw new Error(`nearby: ${res.status} ${await res.text()}`);
    return JSON.parse(await res.text()) as JsonNode[];
  };

  const reach = async (typed: string, from = "127.0.0.1") => {
    const res = await ask("POST", "/reach", { body: JSON.stringify({ code: typed }) }, from);
    const body = await res.text();
    return {
      status: res.status,
      node: res.status === 200 ? (JSON.parse(body) as JsonNode) : undefined,
    };
  };

  return { d, relay, clock, node, ask, nearby, reach };
}

export interface JsonNode {
  network: string;
  node: string;
  key: string;
  name: string;
  networkName: string;
  info: string;
}

// request is a lookup as a host hands it over: its headers are kept as
// given, as a browser's Request would not keep Origin.
export function request(
  method: string,
  path: string,
  o: { headers?: Record<string, string>; body?: ReadableStream<Uint8Array> | string } = {},
): Request {
  const body =
    typeof o.body === "string"
      ? new ReadableStream<Uint8Array>({
          start(c) {
            c.enqueue(new TextEncoder().encode(o.body as string));
            c.close();
          },
        })
      : (o.body ?? null);
  return {
    url: `http://relay.test${path}`,
    method,
    headers: new Headers(o.headers ?? {}),
    body,
  } as unknown as Request;
}

// send gives the relay raw bytes on service 6 and reads its answer: the
// status, or the reset code.
export async function send(conn: Conn, raw: Bytes): Promise<DiscoveryStatus | number> {
  const st = openServiceStream(conn, DISCOVERY_SERVICE);
  try {
    if (raw.length) await st.write(raw);
    await st.closeWrite();
    return await result(st);
  } catch (e) {
    return (e as { code?: number }).code ?? -1;
  } finally {
    st.reset(0);
  }
}

export async function list(conn: Conn, l: Listing): Promise<DiscoveryStatus | number> {
  return send(conn, frame(encodeListing(l)));
}

// result reads one framed result strictly, then the end of the stream.
export async function result(st: Stream): Promise<DiscoveryStatus> {
  let got = new Uint8Array(0);
  for (let c = await st.read(); c; c = await st.read()) {
    const next = new Uint8Array(got.length + c.length);
    next.set(got);
    next.set(c, got.length);
    got = next;
  }
  const n = new DataView(got.buffer).getUint32(0);
  if (got.length !== 4 + n || n > 144) throw new Error("malformed result");
  return decode(DiscoveryResultSchema, got.subarray(4)).status;
}

export const hex = (b: Uint8Array) =>
  Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

export type { DiscoveryNode };
