# Changelog

## Unreleased

- Add optional native IPv4 locality proofs for dialing a pinned remote Network's
  node. Go `locality` discovers and challenges an observed LAN source; TypeScript
  verifies native proofs and guards anonymous dials by expiry and current local
  prefixes. No existing roster or handshake format changes. Responding is
  unsupported on Windows; discovery callers may still use `Find` there.

- Go: add optional `dialpolicy.WithPolicy` connect-time IP/port checks across
  WebSocket, discovery and UPnP HTTP dials, with `dialpolicy.Public` to refuse
  local/private destinations and a callback for trusted exceptions. No policy
  preserves existing destination access.
- Breaking behavior change: Go WebSocket dials no longer follow HTTP redirects.
  Supply the final endpoint URL. Discovery and UPnP already refused redirects.
- TypeScript discovery continues to refuse redirects; platform WebSocket
  address/redirect controls remain unavailable and are documented explicitly.
