# Changelog

## 0.6.4

- LAN discovery by datagram, for networks where multicast DNS does not get
  through: `lan.Scan` asks by UDP multicast to a group the application names
  and by unicast to each host of the device's own local networks (its /24 of
  a larger one, 1024 hosts at most); a Node whose `Advert` sets `Datagrams`
  answers with what its advertisement holds. `lan.Look` asks both ways at
  once. Answers are never larger than queries, go only to local sources and
  are rate limited. spec/lan.md gives the wire format.

## 0.6.3

- Use a pure TypeScript X25519 where WebCrypto lacks it (older WebKit, such as
  Safari 18.1, rejects X25519 with NotSupportedError while supporting the
  rest), decided once by a probe. Hashing, HMAC, AES-GCM and wrapped key
  storage stay in WebCrypto, and wrapped identities stay readable across both.

## 0.6.2

- Support up to 256 relays per owner. Signed rosters keep two bootstrap relays,
  so 0.6.0 and 0.6.1 peers are unaffected; the complete list travels as
  expiring relay hints on authenticated optional mux service 9 and is merged
  with the signed relays.
- Store complete relay lists beside the legacy relay file, which older binaries
  still read; a sidecar whose bootstrap content hash no longer matches is
  ignored with a warning.
- Bound relay registration, relay dialing and probes independently, so dead
  relays delay neither direct paths nor peer dials; cap STUN fan-out.
- Keep displacement backoff across network changes and retry refused services
  slowly; release idle TypeScript relay carriers.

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
