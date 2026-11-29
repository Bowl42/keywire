// copyBytes copies b into memory of its own. Uint8Array.prototype.slice
// would do, but a Node Buffer's slice is a view of the same memory, so a
// secret or key kept from a caller's Buffer would stay the caller's.
export function copyBytes(b: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(b);
}
