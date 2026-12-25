import { create, toBinary } from "@bufbuild/protobuf";
import { validApp } from "./app.ts";
import { copyBytes } from "./bytes.ts";
import { resolveDomain } from "./domain.ts";
import { failedWith, KeywireError } from "./errors.ts";
import { PairAcceptedSchema, PairKind, PairRequestSchema } from "./gen/keywire/v1/pair_pb.ts";
import { CredentialsSchema, HandshakeReplySchema } from "./gen/keywire/v1/roster_pb.ts";
import { freshRoster } from "./guest/roster.ts";
import type { MsgPath } from "./msg-path.ts";
import type { Compression } from "./mux/codec.ts";
import { SessionClosed } from "./mux/errors.ts";
import { CONN_WINDOW, MAX_CONN_WINDOW, MAX_STREAM_WINDOW, STREAM_WINDOW } from "./mux/frame.ts";
import {
  COMPRESSION_IDLE_MS,
  COMPRESSION_MEMORY,
  type Records,
  type SavedSession,
  Session,
  WRITE_QUEUE,
} from "./mux/session.ts";
import type { Stream } from "./mux/stream.ts";
import { CipherState, MAX_MESSAGE, type SavedCipher } from "./noise/cipher.ts";
import { type Bytes, concat, type Keypair } from "./noise/crypto.ts";
import { Handshake } from "./noise/handshake.ts";
import { pairingCode } from "./noise/pair-code.ts";
import { maxCredentials } from "./roster/limits.ts";
import { validName } from "./roster/scan.ts";
import type { Roster } from "./roster/state.ts";
import type { Signer } from "./roster/statement.ts";
import { validSigningKey } from "./roster/verify.ts";
import { decode } from "./strict-proto.ts";
import { checkUrl } from "./urls.ts";
import { WsPath } from "./ws.ts";

// The dialer's first message is: version | pattern | Noise message. Both
// header bytes and the network id are bound into the handshake via the
// prologue, so a peer of another Network or version cannot complete it.
const WIRE_VERSION = 1;
const PATTERN_IK = 1;
// An invite pairs with the invite's secret (Noise XXpsk3).
const PATTERN_PAIR = 2;
// A knock pairs without an invite (plain Noise XX): only the pairing code,
// which the Node's application compares, tells the two ends that they
// reached each other.
const PATTERN_KNOCK = 3;
// While waiting for its pairing's answer the dialer sends empty messages,
// and this one once answered, after which the path carries records.
const PAIR_DONE = Uint8Array.of(1);

// FEATURE_STREAM_ENCODINGS is feature bit 0: streams of services 0 and 16
// to 255 carry an encoding byte, and may be compressed
// (spec/compression.md).
export const FEATURE_STREAM_ENCODINGS = 1n;

// FEATURE_GENESIS_RETIRE is feature bit 2: the side reads genesis-retire
// records, so a guest may push them in a revocation set (spec/guest.md).
// It is internal: not exported from the package.
export const FEATURE_GENESIS_RETIRE = 4n;

// FEATURE_NAMED_SERVICES is feature bit 3: application streams name their
// application, and roster summaries may carry the digests of the records
// services sign (spec/drafts/network-services.md). Internal, and stated by
// no device yet: one that does refuses streams that name none.
export const FEATURE_NAMED_SERVICES = 8n;

// localFeatures are the features a side states in its handshakes:
// genesis-retire records always, and the stream encodings feature only
// with a codec registered.
export function localFeatures(opts: { compression?: Compression | undefined }): bigint {
  return FEATURE_GENESIS_RETIRE | (opts.compression ? FEATURE_STREAM_ENCODINGS : 0n);
}

// CompressionMode chooses what a device compresses of what it sends on
// streams that ask for compression (spec/compression.md, Modes): "auto"
// all of it except on a connection established as end-to-end loopback,
// "off" none (streams it opens are uncompressed, and what it writes on
// compressed streams its peer opens goes plain), "force" all of it,
// loopback or not. A connection in TypeScript is never established as
// loopback: a WebSocket, in a browser or Node, does not tell its socket,
// so "auto" compresses as "force" does. Either compresses only on
// connections that can, within limits.compressionMemory, and never what
// is written with setWriteCompression(false).
export type CompressionMode = "auto" | "off" | "force";

// compressionModeOf is opts' mode, "auto" if it names none; any other
// value is refused.
export function compressionModeOf(opts: { compressionMode?: CompressionMode }): CompressionMode {
  const m = opts.compressionMode ?? "auto";
  if (m !== "auto" && m !== "off" && m !== "force")
    throw new Error('keywire: compressionMode must be "auto", "off" or "force"');
  return m;
}

// checkLoopbackView refuses a dialer's loopback view and proof
// (spec/compression.md, Loopback) that are not ones: a view stated without
// features, of another size than 36 bytes, or of an address that is not a
// loopback address; a proof of another size than 32 bytes, or without a
// view. This side states none: it does not know its socket, so it never
// counts a connection as loopback.
export function checkLoopbackView(
  view: Uint8Array,
  features: bigint,
  proof: Uint8Array = new Uint8Array(0),
): void {
  if (proof.length !== 0 && (proof.length !== 32 || view.length === 0))
    throw new Error("keywire: handshake failed: a malformed loopback proof");
  if (view.length === 0) return;
  if (!features || view.length !== 36)
    throw new Error("keywire: handshake failed: a malformed loopback view");
  for (const at of [0, 18]) {
    const ip = view.subarray(at, at + 16);
    const v4 = ip.subarray(0, 10).every((b) => b === 0) && ip[10] === 0xff && ip[11] === 0xff;
    const loopback = v4 ? ip[12] === 127 : ip.subarray(0, 15).every((b) => b === 0) && ip[15] === 1;
    if (!loopback) throw new Error("keywire: handshake failed: a loopback view not of loopback");
  }
}

// StreamOptions say how a stream is opened.
export interface StreamOptions {
  // compress asks for the stream's data to be compressed, both ways; it is
  // where both devices support it (stream.compressed tells), and the stream
  // is plain otherwise. Compressing a stream that carries both secrets and
  // data others influence can leak the secrets through its lengths
  // (spec/compression.md, Security): write the secrets with
  // stream.setWriteCompression(false). Off by default.
  compress?: boolean;
}

// Limits bound a connection's work. A zero field takes its default
// (defaultLimits), which each field's comment states; one that is negative
// or not an integer is refused, as are the combinations noted below.
export interface Limits {
  // handshakeTimeoutMs bounds each handshake, from opening the path to the
  // end of the Noise exchange. Default 10 s.
  handshakeTimeoutMs: number;
  // pairTimeoutMs bounds how long the dialer waits for the person at the
  // Node to let it in. Default 2 min.
  pairTimeoutMs: number;
  // pairKeepAliveMs is how often the dialer tells the Node it is still
  // waiting; the Node gives up on it after 15 s without word. Default 5 s;
  // it must be shorter than pairTimeoutMs.
  pairKeepAliveMs: number;
  // maxStreams bounds the open streams of each connection. Default 256.
  maxStreams: number;
  // acceptBacklog bounds the streams the peer opened that acceptStream has
  // not taken, and those still to name their service. Default 32.
  acceptBacklog: number;
  // keepAliveMs is how often an idle connection is pinged. Default 3 s; it
  // must be shorter than idleTimeoutMs.
  keepAliveMs: number;
  // idleTimeoutMs closes a connection whose peer has sent nothing for this
  // long, so that the device moves to another path soon. Default 10 s.
  idleTimeoutMs: number;
  // keptIdleTimeoutMs takes idleTimeoutMs's place for a connection
  // carrying a stream whose loss matters: an application or extension
  // stream, or one carrying a whole connection. Silent past idleTimeoutMs,
  // such a connection takes no new stream, which go another path, and is
  // kept for those it carries until this long has passed without a record
  // from the peer; only the transport failing ends it sooner. Default
  // 60 min, as Go's Limits.KeptIdleTimeout; it must not be shorter than
  // idleTimeoutMs.
  keptIdleTimeoutMs: number;
  // stallTimeoutMs closes a connection whose peer stops consuming while we
  // have data for it. Default 30 s.
  stallTimeoutMs: number;
  // streamWindow and connWindow are how many bytes a peer may send ahead
  // of what we have read, per stream and per connection: the most each
  // connection buffers for us, and over a path with round trip RTT, a
  // stream's throughput is at most streamWindow/RTT. They range from 1 MiB
  // and 4 MiB, the defaults, to 16 MiB and 64 MiB.
  streamWindow: number;
  connWindow: number;
  // writeQueue bounds the bytes a stream's writes may hold while they wait
  // for credit, beyond one write waiting alone, each counting 64 bytes
  // more; a write beyond it resets the stream. A writer that awaits each
  // write never comes near it. Default 1 MiB.
  writeQueue: number;
  // compressionMemory bounds, for each connection, the bytes this side's
  // compressed streams hold (spec/compression.md). Sending: about 180 KiB
  // for each with an encoder, 32 KiB for each whose encoder went to
  // another stream, which takes it back as it writes again at no cost in
  // ratio, and 64 KiB for each gathering writes; what has no room is
  // encoded with less. Receiving: 32 KiB for each that has decoded a
  // block, and the body of a block while it is read; a stream with no
  // room even once other streams give up their encoders is reset with
  // code 1, its reads failing with CompressionMemoryError. Encoders go to
  // the streams that wrote last. It bounds each connection; a bound for
  // the whole device is the application's. Default 4 MiB, enough for
  // about 20 streams writing at once.
  compressionMemory: number;
  // compressionIdleMs is how long a compressing stream keeps its encoder
  // without writing; it then keeps only its 32 KiB context, and takes an
  // encoder up again from it, at no cost in ratio, as it next writes.
  // Default 1000.
  compressionIdleMs: number;
  // extensionStreams bounds, on a guest's connection to a Node, the
  // extension streams the Node opened that
  // GuestConn.acceptExtensionStream has not taken; past it, a stream is
  // refused. Default 64, as Go's Limits.ExtensionStreams.
  extensionStreams: number;
}

// limitsOf is opts's limits, else the defaults. A zero field takes its
// default; one that is negative or not an integer is refused, as are
// keepalives no more often than the idle timeout, a kept idle timeout
// shorter than it, a pairing keepalive no
// more often than its whole wait, or windows out of their range.
export function limitsOf(opts: {
  limits?: Limits | undefined;
  domain?: string | undefined;
}): Limits {
  resolveDomain(opts.domain);
  if (!opts.limits) return defaultLimits;
  const l = { ...opts.limits };
  for (const key of Object.keys(defaultLimits) as (keyof Limits)[]) {
    const v = l[key];
    if (!Number.isSafeInteger(v) || v < 0)
      throw new RangeError(`keywire: limits.${key} must be an integer of 0 or more`);
    if (v === 0) l[key] = defaultLimits[key];
  }
  if (l.keepAliveMs >= l.idleTimeoutMs || l.pairKeepAliveMs >= l.pairTimeoutMs)
    throw new RangeError(
      "keywire: keepAliveMs must be shorter than idleTimeoutMs, and pairKeepAliveMs than pairTimeoutMs",
    );
  if (l.keptIdleTimeoutMs < l.idleTimeoutMs)
    throw new RangeError("keywire: keptIdleTimeoutMs must not be shorter than idleTimeoutMs");
  if (
    l.streamWindow < STREAM_WINDOW ||
    l.streamWindow > MAX_STREAM_WINDOW ||
    l.connWindow < CONN_WINDOW ||
    l.connWindow > MAX_CONN_WINDOW
  )
    throw new RangeError(
      "keywire: streamWindow must be from 1 MiB to 16 MiB, and connWindow from 4 MiB to 64 MiB",
    );
  return l;
}

// defaultLimits are the limits a zero Limits field takes.
export const defaultLimits: Limits = {
  handshakeTimeoutMs: 10_000,
  pairTimeoutMs: 120_000,
  pairKeepAliveMs: 5_000,
  maxStreams: 256,
  acceptBacklog: 32,
  // A path that goes silent is given up within seconds, so the client
  // reconnects over another before the person notices.
  keepAliveMs: 3_000,
  idleTimeoutMs: 10_000,
  // A live stream, though, is kept through a long silence.
  keptIdleTimeoutMs: 3_600_000,
  stallTimeoutMs: 30_000,
  streamWindow: STREAM_WINDOW,
  connWindow: CONN_WINDOW,
  writeQueue: WRITE_QUEUE,
  compressionMemory: COMPRESSION_MEMORY,
  compressionIdleMs: COMPRESSION_IDLE_MS,
  extensionStreams: 64,
};

// DialOptions say whom dial connects to, and as what.
export interface DialOptions {
  // app identifies the application, as validApp requires; devices of
  // different applications never connect.
  app: string;
  // domain selects the signature namespace; defaults to "keywire".
  domain?: string;
  // network is the 32-byte NetworkID.
  network: Bytes;
  // keypair is this device's static key.
  keypair: Keypair;
  // remote is the static key the device at url must prove.
  remote: Bytes;
  // credentials are the records that admit this device, at most 16
  // (PairResult.credentials, Roster.credentials). None by default, which
  // only a device that already admits this one takes.
  credentials?: Uint8Array[];
  // limits bound the connection; defaultLimits by default.
  limits?: Limits;
  // signal aborts the dial while it is in progress.
  signal?: AbortSignal;
  // compression registers a stream codec (deflate, from keywire/compress):
  // with it the device states the stream encodings feature, and its
  // streams may be compressed (StreamOptions.compress). Without it, none is
  // stated, and on the wire the device is one without compression.
  compression?: Compression;
  // compressionMode chooses what this side compresses of what it sends:
  // "auto" by default (CompressionMode).
  compressionMode?: CompressionMode;
}

// PairOptions say whom pair pairs with, and as what.
export interface PairOptions extends Omit<DialOptions, "credentials" | "signal"> {
  // signal aborts the pairing until the Node has accepted the device: the
  // call then rejects with signal.reason. Once the Node has accepted, the
  // device is admitted, and an abort cuts only the roster pull short: the
  // call returns the credentials (PairResult.records are them alone).
  signal?: AbortSignal | undefined;
  // name is how the device's member record names it, as validName
  // requires.
  name: string;
  // secret is the invite's one-time pairing secret; without one, the
  // device knocks.
  secret?: Bytes | undefined;
  // onCode shows the code to compare with the Node before it admits us.
  onCode?: (code: string) => void;
  // data is what the application has the device bring, at most
  // MAX_PAIR_DATA bytes, with an invite or a knock. keywire only bounds
  // it; the Node's application reads it to decide the pairing.
  data?: Uint8Array | undefined;
  // now is the clock the roster the pairing pulls is checked at, in ms
  // since the epoch; Date.now by default.
  now?: () => number;
  // signer, if set, is the key the device signs statements with: the
  // pairing states signer.publicKey and proves it holds it, and the
  // device's member record then carries it. None by default, for a member
  // record without a signing key.
  signer?: Signer | undefined;
}

// MAX_PAIR_DATA bounds PairOptions.data, in bytes.
export const MAX_PAIR_DATA = 1024;

// prologue binds a handshake between devices: "keywire" 0x00 | version |
// pattern | network id | app length | app.
export function prologue(app: string, network: Bytes, pattern = PATTERN_IK): Bytes {
  if (!validApp(app)) throw new Error("keywire: app must be 1 to 64 bytes of a-z, 0-9, ., - or _");
  const id = new TextEncoder().encode(app);
  return concat(relayPrologue(network, pattern), Uint8Array.of(id.length), id);
}

// relayPrologue binds a handshake with a relay, which serves every
// application: "keywire" 0x00 | version | pattern | network id.
export function relayPrologue(network: Bytes, pattern: number): Bytes {
  return concat(
    new TextEncoder().encode("keywire"),
    Uint8Array.of(0, WIRE_VERSION, pattern),
    network,
  );
}

// Data in flight is bounded by the connection window, at most
// MAX_CONN_WINDOW; beyond that, control frames and record overhead get a
// fixed allowance. More queued in either direction means the connection is
// stuck or abused.
export const MAX_BUFFERED = MAX_CONN_WINDOW + (1 << 20);

export function checkCredentials(credentials: Uint8Array[] = []): void {
  if (credentials.length > maxCredentials) throw new Error("keywire: too many credentials");
}

function credentialPayload(credentials: Uint8Array[] = [], features = 0n): Bytes {
  checkCredentials(credentials);
  return credentials.length || features
    ? toBinary(CredentialsSchema, create(CredentialsSchema, { records: credentials, features }))
    : EMPTY;
}

export async function dial(url: string, opts: DialOptions): Promise<Conn> {
  checkUrl(url);
  if (opts.network.length !== 32) throw new Error("keywire: network id must be 32 bytes");
  checkCredentials(opts.credentials);
  const limits = limitsOf(opts);
  const path: MsgPath = await WsPath.open(
    url,
    MAX_BUFFERED,
    limits.handshakeTimeoutMs,
    opts.signal,
  );
  return dialPath(path, opts, url);
}

// dialPath runs IK over any bounded message path; where names it in errors.
export async function dialPath(path: MsgPath, opts: DialOptions, where = "peer"): Promise<Conn> {
  if (opts.network.length !== 32) throw new Error("keywire: network id must be 32 bytes");
  const limits = limitsOf(opts);
  const timer = setTimeout(() => path.close(), limits.handshakeTimeoutMs);
  const abort = () => path.close();
  opts.signal?.addEventListener("abort", abort, { once: true });
  try {
    opts.signal?.throwIfAborted();
    const mode = compressionModeOf(opts);
    const features = localFeatures(opts);
    const payload = credentialPayload(opts.credentials, features);
    const hs = await Handshake.create({
      pattern: "IK",
      initiator: true,
      prologue: prologue(opts.app, opts.network),
      static: opts.keypair,
      remoteStatic: opts.remote,
    });
    path.send(concat(Uint8Array.of(WIRE_VERSION, PATTERN_IK), await hs.writeMessage(payload)));
    // The responder's second message carries its features, if we stated
    // ours and it has any; otherwise nothing.
    const reply = await hs.readMessage(await path.read());
    let remote = 0n;
    if (reply.length !== 0) {
      if (!features) throw new Error("keywire: handshake failed: payload in message 2");
      const r = decode(HandshakeReplySchema, reply);
      // This side stated no loopback view: a reply's view, or proof,
      // answers none.
      if (r.loopback.length !== 0 || r.loopbackProof.length !== 0)
        throw new Error("keywire: handshake failed: a loopback view not asked for");
      remote = r.features;
    }
    clearTimeout(timer);
    opts.signal?.throwIfAborted();
    return new Conn(
      path,
      hs,
      opts.remote,
      limits,
      true,
      false,
      undefined,
      features & remote,
      opts.compression,
      mode,
    );
  } catch (e) {
    clearTimeout(timer);
    path.close();
    throw failedWith(`keywire: handshake with ${where} failed: ${(e as Error).message}`, e);
  } finally {
    opts.signal?.removeEventListener("abort", abort);
  }
}

// AcceptOptions say whom acceptPath takes a connection from, and as what.
export interface AcceptOptions {
  app: string;
  // domain selects the signature namespace; defaults to "keywire".
  domain?: string;
  // network is the 32-byte NetworkID.
  network: Bytes;
  // keypair is this device's static key.
  keypair: Keypair;
  // roster decides who is admitted; the dialer's credentials, if it is not
  // admitted yet, are applied to it first.
  roster: Roster;
  // remote, if given, is the only static key taken.
  remote?: Bytes;
  limits?: Limits;
  signal?: AbortSignal;
  // compression registers a stream codec, as DialOptions'.
  compression?: Compression;
  // compressionMode chooses what this side compresses, as DialOptions'.
  compressionMode?: CompressionMode;
}

// acceptPath answers IK (pattern 0x01) over path from a device the roster
// admits, owner or member, as Go's acceptIK; anything else gets no reply
// and closes the path. The connection is the dialer's: this side accepted
// it.
export async function acceptPath(path: MsgPath, opts: AcceptOptions): Promise<Conn> {
  if (opts.network.length !== 32) throw new Error("keywire: network id must be 32 bytes");
  if (resolveDomain(opts.domain) !== opts.roster.domain)
    throw new Error("keywire: roster domain mismatch");
  const limits = limitsOf(opts);
  const timer = setTimeout(() => path.close(), limits.handshakeTimeoutMs);
  const abort = () => path.close();
  opts.signal?.addEventListener("abort", abort, { once: true });
  try {
    opts.signal?.throwIfAborted();
    const mode = compressionModeOf(opts);
    const first = await path.read();
    if (first.length < 2 || first[0] !== WIRE_VERSION || first[1] !== PATTERN_IK)
      throw new Error("unsupported version or pattern");
    const hs = await Handshake.create({
      pattern: "IK",
      initiator: false,
      prologue: prologue(opts.app, opts.network),
      static: opts.keypair,
    });
    const payload = await hs.readMessage(first.subarray(2));
    const remote = hs.remoteStatic!;
    if (opts.remote && !equalBytes(remote, opts.remote)) throw new Error("unexpected static key");
    const now = Date.now();
    // A payload is decoded whether or not the dialer is admitted: it
    // carries the dialer's features too.
    const credentials = payload.length !== 0 ? decode(CredentialsSchema, payload) : undefined;
    if (credentials) {
      checkCredentials(credentials.records);
      checkLoopbackView(credentials.loopback, credentials.features, credentials.loopbackProof);
    }
    if (!opts.roster.admitted(remote, now) && credentials)
      opts.roster.apply(credentials.records, now);
    if (!opts.roster.admitted(remote, Date.now())) throw new Error("dialer not admitted");
    // The reply states this side's features only to a dialer that stated
    // its own: one that did not may refuse any payload.
    const theirs = credentials?.features ?? 0n;
    const ours = localFeatures(opts);
    const reply =
      theirs && ours
        ? toBinary(HandshakeReplySchema, create(HandshakeReplySchema, { features: ours }))
        : EMPTY;
    path.send(await hs.writeMessage(reply));
    clearTimeout(timer);
    opts.signal?.throwIfAborted();
    return new Conn(
      path,
      hs,
      copyBytes(remote),
      limits,
      false,
      false,
      undefined,
      theirs & ours,
      opts.compression,
      mode,
    );
  } catch (e) {
    clearTimeout(timer);
    path.close();
    throw new Error(`keywire: accepting a connection failed: ${(e as Error).message}`);
  } finally {
    opts.signal?.removeEventListener("abort", abort);
  }
}

const equalBytes = (a: Uint8Array, b: Uint8Array) =>
  a.length === b.length && a.every((x, i) => x === b[i]);

// Paired is a pairing's connection to the Node and the credentials it
// gave, before the roster is pulled over the connection.
export interface Paired {
  conn: Conn;
  credentials: Uint8Array[];
}

export function checkPairOptions(opts: PairOptions): void {
  if (opts.network.length !== 32) throw new Error("keywire: network id must be 32 bytes");
  if (!opts.name.isWellFormed() || !validName(new TextEncoder().encode(opts.name)))
    throw new Error(
      "keywire: invalid device name (1-64 UTF-8 bytes, no control or format characters, no white space at either end)",
    );
  if (opts.data !== undefined && opts.data.length > MAX_PAIR_DATA)
    throw new Error(`keywire: pairing data must be at most ${MAX_PAIR_DATA} bytes`);
  if (opts.signer) {
    const key = opts.signer.publicKey;
    if (key.length !== 32 || !validSigningKey(key))
      throw new Error("keywire: the signer's public key is not a valid signing key");
  }
}

// signingKeyMessage is what a pairing dialer signs to prove it holds the
// signing key it states: "<domain> signing key v1" 0x00 | the handshake
// hash after message 2 | its static key.
export function signingKeyMessage(binding: Bytes, local: Bytes, domain?: string): Bytes {
  return concat(
    new TextEncoder().encode(`${resolveDomain(domain)} signing key v1\x00`),
    binding,
    local,
  );
}

// pairPath pairs over any bounded message path; where names it in errors.
export async function pairPath(path: MsgPath, opts: PairOptions, where: string): Promise<Paired> {
  const signing = opts.signer?.publicKey;
  const limits = limitsOf(opts);
  const pattern = opts.secret ? PATTERN_PAIR : PATTERN_KNOCK;
  let timer = setTimeout(() => path.close(), limits.handshakeTimeoutMs);
  let keepAlive: ReturnType<typeof setInterval> | undefined;
  let timedOut = false;
  const { signal } = opts;
  const abort = () => path.close();
  signal?.addEventListener("abort", abort, { once: true });
  try {
    signal?.throwIfAborted();
    const hs = await Handshake.create({
      pattern: opts.secret ? "XXpsk3" : "XX",
      initiator: true,
      prologue: prologue(opts.app, opts.network, pattern),
      static: opts.keypair,
      ...(opts.secret && { psk: opts.secret }),
    });
    const empty = new Uint8Array(0);
    path.send(concat(Uint8Array.of(WIRE_VERSION, pattern), await hs.writeMessage(empty)));
    if ((await hs.readMessage(await path.read())).length !== 0)
      throw new Error("keywire: handshake failed: payload in message 2");
    const rs = hs.remoteStatic;
    if (!rs || rs.length !== opts.remote.length || !rs.every((b, i) => b === opts.remote[i])) {
      throw new Error("responder is not the invited device");
    }
    const features = localFeatures(opts);
    const request = toBinary(
      PairRequestSchema,
      create(PairRequestSchema, {
        features,
        kind: PairKind.DEVICE,
        name: opts.name,
        data: opts.data ?? EMPTY,
        ...(opts.signer &&
          signing && {
            signingKey: signing,
            signingProof: await opts.signer.sign(
              signingKeyMessage(hs.binding, opts.keypair.publicKey, opts.domain),
            ),
          }),
      }),
    );
    path.send(await hs.writeMessage(request));
    clearTimeout(timer);
    timer = setTimeout(() => {
      timedOut = true;
      path.close();
    }, limits.pairTimeoutMs);
    keepAlive = setInterval(() => {
      try {
        path.send(empty);
      } catch {
        // The pending read reports the failed path.
      }
    }, limits.pairKeepAliveMs);
    const code = await pairingCode(hs.hash);
    opts.onCode?.(code);
    const ack = await path.read();
    // The Node accepted: an abort no longer undoes the pairing.
    signal?.removeEventListener("abort", abort);
    clearInterval(keepAlive);
    const payload = await hs.ciphers().recv.decryptWithAd(empty, ack);
    const accepted = decode(PairAcceptedSchema, payload);
    const { credentials } = accepted;
    checkPairCredentials(opts.network, credentials, opts.keypair.publicKey, signing, opts.domain);
    // A responder states its features only to a dialer that stated some.
    if (accepted.features && !features) {
      throw new Error("keywire: handshake failed: features to a dialer that stated none");
    }
    clearTimeout(timer);
    path.send(PAIR_DONE);
    const conn = new Conn(
      path,
      hs,
      opts.remote,
      limits,
      true,
      false,
      undefined,
      features & accepted.features,
      opts.compression,
      compressionModeOf(opts),
    );
    return { conn, credentials };
  } catch (e) {
    clearTimeout(timer);
    clearInterval(keepAlive);
    signal?.removeEventListener("abort", abort);
    path.close();
    if (signal?.aborted) throw signal.reason;
    const reason = timedOut ? "pairing confirmation timed out" : (e as Error).message;
    throw failedWith(`keywire: pairing with ${where} failed: ${reason}`, e);
  }
}

// SavedConn is an idle connection's state, from which Conn.restore goes on
// over the same path.
export interface SavedConn {
  send: SavedCipher;
  recv: SavedCipher;
  session: SavedSession;
}

// Conn is an authenticated, encrypted connection to one peer.
export class Conn {
  readonly peer: Bytes;
  // features are the bits both sides stated in the handshake
  // (FEATURE_STREAM_ENCODINGS, FEATURE_GENESIS_RETIRE).
  readonly features: bigint;
  // loopback says the handshake established the connection as end-to-end
  // loopback (spec/compression.md, Loopback): never, in TypeScript, which
  // does not know its socket.
  readonly loopback = false;
  readonly #session: Session;
  readonly #records: SecureRecords;
  readonly #ciphers: { send: CipherState; recv: CipherState };
  readonly #receiving = { busy: true };
  readonly #away = Promise.withResolvers<void>();
  // #overdue are onOverdue's listeners: the client's one for each
  // connection it tracks.
  readonly #overdue = new Set<() => void>();
  #onSettle: (() => void) | undefined;
  #settling = false;

  // saved, if given, is the session state the connection goes on from.
  constructor(
    path: MsgPath,
    hs: Pick<Handshake, "ciphers">,
    peer: Bytes,
    limits: Limits,
    dialer = true,
    refuseApplication = false,
    saved?: SavedSession,
    features = 0n,
    compression?: Compression,
    compressionMode: CompressionMode = "auto",
  ) {
    this.peer = peer;
    this.features = features;
    this.#ciphers = hs.ciphers();
    const { send, recv } = this.#ciphers;
    const records = new SecureRecords(path, send, () => this.#settle());
    this.#records = records;
    this.#session = new Session(
      records,
      {
        dialer,
        maxStreams: limits.maxStreams,
        acceptBacklog: limits.acceptBacklog,
        keepAliveMs: limits.keepAliveMs,
        timeoutMs: limits.idleTimeoutMs,
        keptTimeoutMs: limits.keptIdleTimeoutMs,
        onOverdue: () => {
          for (const f of this.#overdue) f();
        },
        stallTimeoutMs: limits.stallTimeoutMs,
        serviceTimeoutMs: SERVICE_TIMEOUT_MS,
        refuseApplication,
        streamWindow: limits.streamWindow,
        connWindow: limits.connWindow,
        writeQueue: limits.writeQueue,
        ...(compression && (features & FEATURE_STREAM_ENCODINGS) !== 0n && { compression }),
        // Never loopback here: only "off" compresses nothing.
        plainWrites: compressionMode === "off",
        compressionMemory: limits.compressionMemory,
        compressionIdleMs: limits.compressionIdleMs,
        onGoAway: () => this.#away.resolve(),
      },
      saved,
    );
    sessions.set(this, this.#session);
    records.onError = (err) => this.#session.fail(err);
    path.onError = (err) => this.#session.fail(new SessionClosed(err.message));
    void receive(path, recv, this.#session, this.#receiving, () => this.#settle());
  }

  // restore goes on with a connection saved over path, whose peer has
  // carried on with it all along.
  static async restore(
    path: MsgPath,
    saved: SavedConn,
    peer: Bytes,
    limits: Limits,
    dialer: boolean,
    refuseApplication = false,
  ): Promise<Conn> {
    const send = await CipherState.restore(saved.send);
    const recv = await CipherState.restore(saved.recv);
    const ciphers = () => ({ send, recv });
    return new Conn(path, { ciphers }, peer, limits, dialer, refuseApplication, saved.session);
  }

  // save returns the connection's state while it is idle: no streams,
  // nothing received unread or to send. Its ciphers must have been made to
  // be kept.
  save(): SavedConn | undefined {
    if (this.#receiving.busy || !this.#records.idle) return undefined;
    const session = this.#session.save();
    if (!session) return undefined;
    return {
      send: this.#ciphers.send.save(),
      recv: this.#ciphers.recv.save(),
      session,
    };
  }

  // onSettle hears, soon after, that the connection received or sent: the
  // moment to save it, if it is idle.
  set onSettle(fn: () => void) {
    this.#onSettle = fn;
  }

  #settle(): void {
    if (!this.#onSettle || this.#settling) return;
    this.#settling = true;
    queueMicrotask(() => {
      this.#settling = false;
      this.#onSettle?.();
    });
  }

  // silence is how long the peer has sent nothing, in ms.
  silence(): number {
    return this.#session.silence();
  }

  // idleBound is how long the peer may stay silent before the connection
  // ends: idleTimeoutMs, or keptIdleTimeoutMs while it carries a stream
  // whose loss matters.
  idleBound(): number {
    return this.#session.idleBound();
  }

  // overdue reports a connection silent past idleTimeoutMs that is kept
  // only for the streams it carries: new streams should take another path.
  get overdue(): boolean {
    return this.#session.overdue();
  }

  // onOverdue has f called each time the connection becomes overdue, as a
  // keepalive finds it so.
  onOverdue(f: () => void): void {
    this.#overdue.add(f);
  }

  // openStream opens an application stream; options.compress asks for it
  // to be compressed.
  openStream(options?: StreamOptions): Stream {
    const st = this.#session.openServiceStream(0, options?.compress === true);
    st.peer = this.peer;
    // The application's streams outlive a missed liveness probe.
    st.keep();
    return st;
  }

  async acceptStream(): Promise<Stream> {
    const st = await this.#session.acceptStream();
    st.peer = this.peer;
    st.keep();
    return st;
  }

  // goAway stops opening streams on the connection and asks the peer to
  // stop too; open streams carry on, and the connection ends once they do.
  goAway(): void {
    this.#session.goAway();
    this.#away.resolve();
  }

  get goingAway(): boolean {
    return this.#session.goingAway;
  }

  // wentAway resolves once either side has gone away.
  get wentAway(): Promise<void> {
    return this.#away.promise;
  }

  close(): void {
    this.#session.close();
  }

  rtt(): number {
    return this.#session.rtt();
  }

  // rttSample is the last round trip measured, in ms, and how many were.
  rttSample(): { sample: number; count: number } {
    return this.#session.rttSample();
  }

  // measure sends a PING for a round-trip sample unless one is outstanding
  // for less than staleMs; it neither waits nor fails the connection.
  measure(staleMs: number): void {
    this.#session.measure(staleMs);
  }

  // streams counts the connection's open streams.
  streams(): number {
    return this.#session.streams;
  }

  probe(timeoutMs: number): Promise<void> {
    return this.#session.probe(timeoutMs);
  }

  // closed resolves with the reason once the connection ends.
  get closed(): Promise<Error> {
    return this.#session.closed;
  }
}

// receive decrypts messages that have already arrived concurrently (nonces
// are taken in arrival order) and hands them to the session in order. It is
// busy but while it waits with nothing unread.
async function receive(
  path: MsgPath,
  recv: CipherState,
  session: Session,
  receiving: { busy: boolean },
  settle: () => void,
): Promise<void> {
  const decrypt = (msg: Bytes) => {
    if (msg.length > MAX_MESSAGE) throw new Error("keywire: message exceeds limit");
    return recv.decryptWithAd(EMPTY, msg);
  };
  try {
    for (;;) {
      let first = path.tryRead();
      if (!first) {
        receiving.busy = false;
        settle();
        first = await path.read();
        receiving.busy = true;
      }
      const batch = [decrypt(first)];
      while (batch.length < 16) {
        const m = path.tryRead();
        if (!m) break;
        batch.push(decrypt(m));
      }
      for (const p of batch) session.receive(await p);
    }
  } catch (e) {
    session.fail(e as Error);
  }
}

// SecureRecords encrypts each record as soon as it is written: WebCrypto
// copies the input synchronously, so the caller may reuse the buffer, and
// nonces follow call order. Sends wait for encryptions in that same order.
class SecureRecords implements Records {
  readonly #path: MsgPath;
  readonly #send: CipherState;
  readonly #sent: () => void;
  #queue: Promise<Bytes>[] = [];
  #queued = 0;
  #running = false;
  #closed = false;
  onError: (err: Error) => void = () => {};

  constructor(path: MsgPath, send: CipherState, sent: () => void) {
    this.#path = path;
    this.#send = send;
    this.#sent = sent;
  }

  // idle says every record written has been sent.
  get idle(): boolean {
    return this.#queue.length === 0 && !this.#running;
  }

  write(record: Bytes): void {
    if (this.#closed) return;
    this.#queued += record.length;
    if (this.#queued + this.#path.pending > MAX_BUFFERED) {
      this.onError(new Error("keywire: send queue limit exceeded"));
      return;
    }
    this.#queue.push(this.#send.encryptWithAd(EMPTY, record));
    if (!this.#running) void this.#drain();
  }

  close(): void {
    this.#closed = true;
    this.#queue = [];
    this.#path.close();
  }

  async #drain(): Promise<void> {
    this.#running = true;
    try {
      for (let p = this.#queue.shift(); p && !this.#closed; p = this.#queue.shift()) {
        const ct = await p;
        this.#queued -= ct.length - 16;
        if (!this.#closed) this.#path.send(ct);
        this.#sent();
      }
    } catch (e) {
      this.onError(e as Error);
    } finally {
      this.#running = false;
    }
  }
}

const EMPTY = new Uint8Array(0);

const SERVICE_TIMEOUT_MS = 5_000;
const sessions = new WeakMap<Conn, Session>();
const guests = new WeakSet<Conn>();

export function markGuest(conn: Conn): void {
  guests.add(conn);
}

export function openServiceStream(conn: Conn, service: number): Stream {
  if (!Number.isInteger(service) || service < 0 || service > 255)
    throw new Error("keywire: invalid service byte");
  if (guests.has(conn) && service !== 4 && service !== 8)
    throw new Error("keywire: guest connection cannot open Network services");
  return sessions.get(conn)!.openServiceStream(service);
}

export function registerService(
  conn: Conn,
  service: number,
  handler: (stream: Stream) => void,
): void {
  if (guests.has(conn)) throw new Error("keywire: guest connection cannot register services");
  sessions.get(conn)!.registerService(service, handler);
}

// Services FIRST_EXTENSION_SERVICE to LAST_EXTENSION_SERVICE are kept for
// extensions: protocols a module other than keywire's core serves on the
// connections between a Network's devices. Services below
// FIRST_EXTENSION_SERVICE are the core's (spec/mux.md).
export const FIRST_EXTENSION_SERVICE = 16;
export const LAST_EXTENSION_SERVICE = 255;

const extensions = new WeakMap<Conn, Set<number>>();

function checkExtensionService(service: number): void {
  if (
    !Number.isInteger(service) ||
    service < FIRST_EXTENSION_SERVICE ||
    service > LAST_EXTENSION_SERVICE
  )
    throw new RangeError(
      `keywire: an extension service is ${FIRST_EXTENSION_SERVICE} to ${LAST_EXTENSION_SERVICE}`,
    );
}

// serveExtension has conn hand every stream of service its peer opens to
// handler, which owns it. service is an extension service, claimed once a
// connection; guest connections take none. The extension ends with the
// connection (conn.closed).
export function serveExtension(
  conn: Conn,
  service: number,
  handler: (stream: Stream) => void,
): void {
  checkExtensionService(service);
  if (guests.has(conn)) throw new Error("keywire: guest connections take no extension");
  const claimed = extensions.get(conn) ?? new Set<number>();
  extensions.set(conn, claimed);
  if (claimed.has(service))
    throw new Error(`keywire: extension service ${service} is claimed twice`);
  claimed.add(service);
  sessions.get(conn)!.registerService(service, (stream) => {
    stream.keep();
    handler(stream);
  });
}

// openExtensionStream opens a stream of an extension service conn serves.
export function openExtensionStream(conn: Conn, service: number, options?: StreamOptions): Stream {
  checkExtensionService(service);
  if (!extensions.get(conn)?.has(service))
    throw new KeywireError("not-extension", `service ${service}`);
  const st = sessions.get(conn)!.openServiceStream(service, options?.compress === true);
  st.keep();
  return st;
}

// serveGuestExtensions has conn, a guest's connection to a Node made with
// a share, hand every extension stream the Node opens to handler, with its
// service. It is called once, as the connection is made.
export function serveGuestExtensions(
  conn: Conn,
  handler: (service: number, stream: Stream) => void,
): void {
  if (!guests.has(conn)) throw new Error("keywire: not a guest connection");
  const session = sessions.get(conn)!;
  for (let s = FIRST_EXTENSION_SERVICE; s <= LAST_EXTENSION_SERVICE; s++)
    session.registerService(s, (stream) => {
      stream.keep();
      handler(s, stream);
    });
}

// openGuestExtensionStream opens a stream of an extension service on
// conn, a guest's connection to a Node.
export function openGuestExtensionStream(
  conn: Conn,
  service: number,
  options?: StreamOptions,
): Stream {
  checkExtensionService(service);
  if (!guests.has(conn)) throw new Error("keywire: not a guest connection");
  const st = sessions.get(conn)!.openServiceStream(service, options?.compress === true);
  st.keep();
  return st;
}

// checkPairCredentials refuses credentials from a pairing unless every
// record holds and they admit this device as a member, with the signing
// key it stated (none if undefined).
export function checkPairCredentials(
  network: Bytes,
  credentials: Uint8Array[],
  local: Bytes,
  signing: Uint8Array | undefined,
  domain?: string,
): void {
  let roster: Roster;
  try {
    roster = freshRoster(network, credentials, Date.now(), domain);
  } catch {
    throw new Error("invalid pairing credentials");
  }
  if (roster.admitted(local, Date.now())?.role !== "member")
    throw new Error("pairing credentials do not admit this device");
  const granted = roster.members(Date.now()).find((m) => equalBytes(m.noiseKey, local))?.signingKey;
  if (
    !(granted === undefined
      ? signing === undefined
      : signing !== undefined && equalBytes(granted, signing))
  )
    throw new Error("pairing credentials do not carry this device's signing key");
}
