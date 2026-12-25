export type RosterCode =
  | "size"
  | "version"
  | "signer_key"
  | "signature"
  | "field_unknown"
  | "field_order"
  | "field_duplicate"
  | "wire_type"
  | "varint"
  | "default_encoded"
  | "trailing"
  | "kind"
  | "field_missing"
  | "field_forbidden"
  | "range"
  | "name"
  | "meta"
  | "endpoint"
  | "key"
  | "node_id"
  | "pin"
  | "app"
  | "relay_id"
  | "genesis"
  | "not_owner"
  | "expired"
  | "limit";

export class RosterError extends Error {
  constructor(readonly code: RosterCode) {
    super(`roster: ${code}`);
  }
}

export function fail(code: RosterCode): never {
  throw new RosterError(code);
}
