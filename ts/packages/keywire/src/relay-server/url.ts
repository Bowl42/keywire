// relayUrlNetwork is the Network, in lowercase hex, that a dial to the Relay
// names as the last element of its URL path, or "" for none. The element is
// exactly 64 lowercase hex digits, as devices write it, and ends the path.
export function relayUrlNetwork(path: string): string {
  const last = path.slice(path.lastIndexOf("/") + 1);
  return /^[0-9a-f]{64}$/.test(last) ? last : "";
}
