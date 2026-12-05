# Relay hints

Signed node records retain at most two relay URLs. Version 0.6.2 adds
optional mux service 9 between authenticated, currently admitted Network
members. Earlier peers refuse the stream and continue using the signed
bootstrap URLs; handshake payloads and signed records are unchanged.

An exchange has one frame in each direction, opener first. A frame is a
four-byte big-endian unsigned length followed by UTF-8 JSON, at most
36864 bytes before decoding:

```
{"urls":["wss://relay.example/"],"ttl":600}
```

`urls` contains at most 256 distinct URLs in the endpoint grammar.
`ttl` is an integer lifetime in seconds, from 1 through 600. Receivers
measure expiry from receipt on their own clock. Senders use 600 seconds.
Both sides close their write half after their frame; trailing data is an
error. Exchanges have a ten-second deadline and at most one incoming and
one outgoing exchange per connection. Invalid or unauthenticated exchanges
are reset; guests cannot use the service.

Only an owner may advertise a nonempty list, and only for itself: the
connection's authenticated static key identifies the owner. Members send
an empty list. Hints are not forwarded as another owner's authority.
Receivers retain hints for at most the roster's 32 owners and remove expired
or no-longer-admitted entries. They merge hints with the owner's signed
URLs, retaining the signed URLs when limiting the result to 256. Dial order
then prefers existing sessions and previously measured faster paths. An
expired hint never removes the signed bootstrap list.

Both sides refresh once a minute. Failures retry with exponential backoff
from one second up to one minute. A refused service retries every ten minutes: refusal can also mean
a temporary stream limit or backlog, rather than an unknown service.
Closing a connection ends its refresh loop. Relay registrations cover the
whole locally configured list; individual failures use per-relay retry
backoff. Registration attempts and peer relay dials have separate four-slot
limits. Relay races run at most four attempts at once; direct paths,
forwarders and tiny liveness probes are not queued behind relay work. STUN considers at most four relay hosts and four explicit servers.

Network changes shorten ordinary relay retry timers to at most one second,
without resetting the accumulated delay. Sooner retries are preserved, and
displacement backoff is unchanged.

The local relay file keeps its version-1 shape and the first two URLs.
The full list is stored separately with suffix `.full`; it is used only
while its first two URLs and SHA-256 hash of the bootstrap file contents
still match. Timestamps are irrelevant; copying the data directory preserves the full
list. A byte-identical bootstrap rewrite is indistinguishable from an
unchanged copy and retains the full list. Unreadable or mismatched sidecars
produce a warning and fall back to the bootstrap list. Thus a legacy
reader accepts the bootstrap file, and changes made after downgrade take
precedence over a stale sidecar.
