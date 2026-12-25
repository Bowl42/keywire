import type { RosterCode } from "./errors.ts";

// A service is a Node that serves one application; it is never an owner.
export type Role = "member" | "owner" | "service";

// Service is a Node that serves one application: it signs only a node
// record of itself, tokens and statements.
export interface Service {
  signingKey: Uint8Array;
  noiseKey: Uint8Array;
  nodeId: Uint8Array;
  // app is the application it serves, as the owner that signed it decided.
  app: string;
  name: string;
  // meta is its node record's, or its service record's without one.
  meta: Uint8Array;
  endpoints: string[];
  relays: string[];
  // relayIds are the relay ids of relays, in its order, or none.
  relayIds: Uint8Array[];
  expiresMs: number;
  signer: Uint8Array;
  // conflict means an owner or another service has the same nodeId: this
  // one is not admitted.
  conflict: boolean;
}

export interface Owner {
  signingKey: Uint8Array;
  noiseKey: Uint8Array;
  // nodeId names the Node in the Network, whatever its keys.
  nodeId: Uint8Array;
  name: string;
  // meta is what the Node's own node record says of it for the
  // application, empty if nothing.
  meta: Uint8Array;
  endpoints: string[];
  relays: string[];
  // conflict means another owner has the same nodeId: neither is admitted
  // until one is removed.
  conflict: boolean;
}

export interface Member {
  noiseKey: Uint8Array;
  name: string;
  // meta is what the member record says of the device for the
  // application, empty if nothing.
  meta: Uint8Array;
  expiresMs: number;
  signer: Uint8Array;
  // signingKey is the key the member signs statements with, as its record
  // names it; absent for none.
  signingKey?: Uint8Array;
  // app is the application the device belongs to, as the owner that signed
  // it decided; absent for none.
  app?: string;
}

export interface InputResult {
  accepted: boolean;
  code: RosterCode | "";
  // This input added a record that survived retention.
  changed: boolean;
}

export interface ApplyResult {
  // Results follows input order. An oversized batch fails before allocation.
  results: InputResult[];
  changed: boolean;
  // A roster-wide limit rejects the merge atomically; input failures use code.
  error?: RosterCode;
}

export interface SignerDigest {
  signer: Uint8Array;
  maxSeq: number;
  digest: Uint8Array;
}
