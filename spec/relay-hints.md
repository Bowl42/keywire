# Relay hints

Signed node records retain at most two relay URLs. Version 0.6.2 adds
optional mux service 9 between authenticated, currently admitted Network
members. Earlier peers refuse the stream and continue using the signed
bootstrap URLs; handshake payloads and signed records are unchanged.

An exchange has one frame in each direction, opener first. A frame is a
four-byte big-endian unsigned length followed by UTF-8 JSON, at most
36864 bytes before decoding:

```
{"urls":["wss://relay.example/"],"expires":1800000000}
```

`urls` contains at most 256 distinct URLs in the endpoint grammar.
`expires` is an integer Unix time in seconds, after the receiver's current
time and no later than 660 seconds ahead. Senders use a 600-second lifetime.
Both sides close their write half after their frame; trailing data is an
error. Exchanges have a ten-second deadline and at most one incoming and
one outgoing exchange per connection. Invalid or unauthenticated exchanges
are reset; guests cannot use the service.

Only an owner may advertise a nonempty list, and only for itself: the
connection's authenticated static key identifies the owner. Members send
an empty list. Hints are not forwarded as another owner's authority.
Receivers retain hints for at most the roster's 32 owners and remove expired
or no-longer-admitted entries. They merge hints with the owner's signed
URLs, retaining signed URLs first and limiting the result to 256. An
expired hint never removes the signed bootstrap list.

Both sides refresh once a minute. Failures retry with exponential backoff
from one second up to one minute, including a peer that lacks the service.
Closing a connection ends its refresh loop. Relay registrations cover the
whole locally configured list; individual failures use per-relay retry
backoff. Relay dial races and connection probes run at most four attempts
at once. STUN considers at most four relay hosts and four explicit servers.

The local relay file keeps its version-1 shape and the first two URLs.
The full list is stored separately with suffix `.full`; it is used only
while its first two URLs still match the bootstrap file. Thus a legacy
reader accepts the bootstrap file, and changes made after downgrade take
precedence over a stale sidecar.
