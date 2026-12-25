import { toBinary } from "@bufbuild/protobuf";
import { bytesToHex } from "@noble/hashes/utils.js";
import { resolveDomain } from "../domain.ts";
import { type GuestHello, TokenKind, TokenSchema } from "../gen/keywire/v1/guest_pb.ts";
import type { RelayHello } from "../gen/keywire/v1/relay_pb.ts";
import { equalBytes } from "../guest/equal-bytes.ts";
import { inviteMessage } from "../guest/hello.ts";
import { freshRoster } from "../guest/roster.ts";
import type { Bytes } from "../noise/crypto.ts";
import { maxCredentials } from "../roster/limits.ts";
import { verifyBytes } from "../roster/verify.ts";
import { verifyToken } from "../token.ts";

// RelayGuest is a device outside the Network, let in to reach one Node.
export interface RelayGuest {
  // grantee counts the guest's sessions: its Network, or an anonymous
  // guest's key.
  grantee: string;
  // node is the one Node it may forward to, in hex.
  node: string;
  // expiresMs ends its session; 0 for never.
  expiresMs: number;
  // pairing is a device let in only to pair with node; knock, one that
  // pairs without an invite.
  pairing: boolean;
  knock: boolean;
}

export interface RelayPeer {
  key: Bytes;
  role: "member" | "owner" | "service" | "guest";
  name: string;
  // node is the Node an owner or a service registers, in hex; "" for none.
  node: string;
  // claim is, for a Node that registers, the record its records admitted
  // it by, which decides who holds its Node's registration.
  claim?: NodeClaim;
  guest?: RelayGuest;
}

// NodeClaim is the owner-add or service record a Node's records admitted
// it by: its signing key in hex, its seq, and its record id in hex.
export interface NodeClaim {
  signing: string;
  seq: number;
  id: string;
  // expiresMs ends a service's session; absent for an owner.
  expiresMs?: number;
}

// registers tells whether peer registers a Node, for the relay to forward
// to.
export function registers(peer: RelayPeer): boolean {
  return (peer.role === "owner" || peer.role === "service") && peer.node !== "";
}

// displaces tells whether peer, a Node registering, takes the registration
// over from old, the Node holding it, as Go's displaces. An owner displaces a
// service and never the reverse, as in any roster holding both, whatever their
// keys. The same key does: a Node restarting, or a second process of it, which
// it tells it was replaced. So does the same Node by a later record, its Noise
// key rotated: old's key is no longer the Node's. Any other key is refused,
// the registration staying with old: two owners, or two services, claiming the
// same Node conflict in a roster, which admits neither.
export function displaces(peer: RelayPeer, old: RelayPeer): boolean {
  if (peer.role !== old.role) return peer.role === "owner";
  if (equalBytes(peer.key, old.key)) return true;
  const a = peer.claim;
  const b = old.claim;
  if (!a || !b || a.signing !== b.signing) return false;
  return a.seq !== b.seq ? a.seq > b.seq : a.id > b.id;
}

class AdmissionError extends Error {
  constructor() {
    super("keywire: relay admission refused");
  }
}

function refuse(): never {
  throw new AdmissionError();
}

// admit tells who the hello of a relay session in network makes key, or
// throws. binding is the handshake hash after the second message.
export function admit(
  hello: RelayHello,
  network: Uint8Array,
  key: Bytes,
  binding: Uint8Array,
  nowMs: number,
  pairLifetimeMs: number,
  domain?: string,
): RelayPeer {
  if (hello.records.length > maxCredentials) refuse();
  if (hello.pairNode.length !== 0) return pairer(hello, key, nowMs + pairLifetimeMs);
  if (hello.guest) return guest(hello, hello.guest, network, key, binding, nowMs, domain);
  // A member or an owner proves itself with records alone.
  if (hello.invite || hello.inviteSignature.length !== 0 || hello.knock) refuse();
  const roster = attempt(() => freshRoster(network, hello.records, nowMs, domain));
  const admitted = roster.admitted(key, nowMs) ?? refuse();
  // Relay admission uses expiry at now, without the roster's clock-skew grace.
  if (admitted.role === "member") {
    const member = roster.members(nowMs).find((m) => equalBytes(m.noiseKey, key));
    if (member && member.expiresMs <= nowMs) refuse();
    return { key, role: "member", name: admitted.name, node: "" };
  }
  const { role, signing, nodeId, seq, id, expiresMs } = roster.node(key, nowMs) ?? refuse();
  if (role === "service" && expiresMs <= nowMs) refuse();
  const node = nodeId.some((b) => b !== 0) ? bytesToHex(nodeId) : "";
  const claim = { signing, seq, id, ...(role === "service" && { expiresMs }) };
  return { key, role, name: admitted.name, node, ...(node !== "" && { claim }) };
}

// pairer admits a device outside the Network only to pair with the one Node
// it names, until expiresMs.
function pairer(hello: RelayHello, key: Bytes, expiresMs: number): RelayPeer {
  if (
    hello.pairNode.length !== 16 ||
    hello.records.length !== 0 ||
    hello.guest ||
    hello.invite ||
    hello.inviteSignature.length !== 0
  )
    refuse();
  const guest = {
    grantee: `key:${bytesToHex(key)}`,
    node: bytesToHex(hello.pairNode),
    expiresMs,
    pairing: true,
    knock: hello.knock,
  };
  return { key, role: "guest", name: "", node: "", guest };
}

function guest(
  hello: RelayHello,
  g: GuestHello,
  network: Uint8Array,
  key: Bytes,
  binding: Uint8Array,
  nowMs: number,
  domain?: string,
): RelayPeer {
  if (hello.records.length !== 0 || hello.knock) refuse();
  const identity = guestIdentity(g, network, key, nowMs, domain);
  if (g.share && (hello.invite || hello.inviteSignature.length !== 0)) refuse();
  const wire = g.share ?? hello.invite ?? refuse();
  const token = attempt(() => verifyToken(toBinary(TokenSchema, wire), network, nowMs, domain));
  if (g.share) {
    if (
      token.kind !== TokenKind.SHARE ||
      token.anonymous !== identity.anonymous ||
      !equalBytes(token.grantee, identity.id)
    )
      refuse();
  } else if (
    token.kind !== TokenKind.INVITE ||
    !verifyBytes(
      token.inviteKey,
      hello.inviteSignature,
      inviteMessage(`${resolveDomain(domain)} invite relay v1`, binding, identity.id),
    )
  )
    refuse();
  const tokenExpires = Number(token.expiresMs);
  const expiresMs =
    identity.expiresMs === 0 || (tokenExpires !== 0 && tokenExpires < identity.expiresMs)
      ? tokenExpires
      : identity.expiresMs;
  const grantee = `${identity.anonymous ? "key" : "network"}:${bytesToHex(identity.id)}`;
  const relayGuest = {
    grantee,
    node: bytesToHex(token.nodeId),
    expiresMs,
    pairing: false,
    knock: false,
  };
  return { key, role: "guest", name: identity.name, node: "", guest: relayGuest };
}

// guestIdentity is an anonymous guest's key, or the member of another
// Network that the guest's records make it.
function guestIdentity(
  g: GuestHello,
  network: Uint8Array,
  key: Bytes,
  nowMs: number,
  domain?: string,
) {
  if (g.network.length === 0) {
    if (g.records.length !== 0) refuse();
    return { anonymous: true, id: key, name: "", expiresMs: 0 };
  }
  if (g.network.length !== 32 || equalBytes(g.network, network)) refuse();
  const roster = attempt(() => freshRoster(g.network, g.records, nowMs, domain));
  const admitted = roster.admitted(key, nowMs);
  if (admitted?.role !== "member") refuse();
  const member = roster.members(nowMs).find((m) => equalBytes(m.noiseKey, key));
  if (!member || member.expiresMs <= Math.max(0, nowMs)) refuse();
  return { anonymous: false, id: g.network, name: admitted.name, expiresMs: member.expiresMs };
}

function attempt<T>(f: () => T): T {
  try {
    return f();
  } catch {
    refuse();
  }
}
