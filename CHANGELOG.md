# Changelog

## 0.6.2

- Keep peer relay dials independent of registration queues, bound relay races
  without delaying direct paths, and release idle TypeScript relay carriers.
- Measure relay-hint expiry from receipt, retry refused services slowly,
  and honor relay-file edits made by older binaries.
- Preserve complete relay lists across data-directory copies; warn and use
  bootstrap relays when a sidecar is corrupt or its content hash mismatches.

- Preserve displacement backoff and rate-limit retries after network changes.
- Support up to 256 relays per owner while retaining two bootstrap URLs in
  signed rosters, readable by 0.6.0 and 0.6.1 peers.
- Exchange expiring relay hints on authenticated optional mux service 9;
  signed URLs are retained when learned URLs are merged.
- Bound relay dialing and probes, cap STUN fan-out, and retain retry backoff.
- Keep relay files readable after downgrade using a separate full-list file.
- Exercise published 0.6.1 Go and TypeScript peers, anonymous guests, and the
  packaged Cloudflare relay against five-relay Nodes.

## 0.6.1

- Add optional native IPv4 locality proofs for dialing a pinned remote Network's
  node. Go `locality` discovers and challenges an observed LAN source; TypeScript
  verifies native proofs and guards anonymous dials by expiry and current local
  prefixes. No existing roster or handshake format changes. Responding is
  unsupported on Windows; discovery callers may still use `Find` there.

## 0.6.0

- Go: add optional `dialpolicy.WithPolicy` connect-time IP/port checks across
  WebSocket, discovery and UPnP HTTP dials, with `dialpolicy.Public` to refuse
  local/private destinations and a callback for trusted exceptions. No policy
  preserves existing destination access.
- Breaking behavior change: Go WebSocket dials no longer follow HTTP redirects.
  Supply the final endpoint URL. Discovery and UPnP already refused redirects.
- TypeScript discovery continues to refuse redirects; platform WebSocket
  address/redirect controls remain unavailable and are documented explicitly.
