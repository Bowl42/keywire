# Changelog

## Unreleased

- Go: add optional `dialpolicy.WithPolicy` connect-time IP/port checks across
  WebSocket, discovery and UPnP HTTP dials, with `dialpolicy.Public` to refuse
  local/private destinations and a callback for trusted exceptions. No policy
  preserves existing destination access.
- Breaking behavior change: Go WebSocket dials no longer follow HTTP redirects.
  Supply the final endpoint URL. Discovery and UPnP already refused redirects.
- TypeScript discovery continues to refuse redirects; platform WebSocket
  address/redirect controls remain unavailable and are documented explicitly.
