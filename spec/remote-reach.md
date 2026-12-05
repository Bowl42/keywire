# Remote node locality

## Native IPv4 locality proof

Go's `locality` package discovers one pinned remote node on a local network.
Connected prefixes must come from active multicast-capable interfaces, excluding
loopback, point-to-point interfaces and conventional tunnel/VPN interface names.
Tunnel exclusion is best effort: it uses interface flags and name heuristics.
Virtual bridges and user-named VPN adapters may still count as local.
VPN routes alone are not evidence of physical LAN proximity. Native hosts giving
prefixes to TypeScript must apply the same interface exclusions.

`Serve` is unsupported on Windows and returns a clear error: the required IPv4
packet destination control messages are unavailable. `Find` remains available
when multicast and an eligible IPv4 interface are usable. On other platforms,
failure to enable destination control messages also closes the sockets and
returns an error; no responder runs without destination binding.
Browsers cannot observe a UDP packet's source or the host's connected prefixes;
they must delegate discovery to a native host. TypeScript verifies the shared
proof format when a native transport supplies that observation.

Discovery uses multicast group 239.255.42.61, UDP port 4261. All messages target
a NetworkID and Noise host key. A discovery request and hint are exactly:

```
0(u8) | NetworkID(32) | host key(32)
```

The node responds from its separate ephemeral unicast proof socket. A hint is
untrusted: the caller sends a new cryptographic nonce to that observed source
IP and UDP port. It keeps at most four outstanding challenges, replacing the oldest unverified
hint when full, and sends at most sixteen challenges per Find attempt.
Discovery uses at most 32 interfaces and 64 connected IPv4
prefixes, with an overall one-second deadline (or the caller's shorter deadline):

```
1(u8) | NetworkID(32) | host key(32) | nonce(32)
```

Discovery and challenge traffic is limited to one IP hop. The responder only answers on-link sources.
Discovery-request sender addresses are not verified: a sender may spoof another
local address, causing bounded hints or challenges to that address. These packets
carry no dial permission. The responder signs the following statement,
under the configured domain and purpose `node.locality`:

```
nonce(32) | destination IP(16, IPv4-mapped IPv6) | TCP port(u16 big endian)
```

The destination IP comes from the receiving socket's destination control
message, not the request. The port is the configured WebSocket listener's.
The response carries the existing statement encoding and signer proof:

```
1(u8) | statement size(u16) | statement | record count(u8)
      | (record size(u16) | roster record)*count
```

Existing statement and signer-proof bounds apply; records are at most 1536
bytes and the whole datagram is bounded before parsing. The responder processes
at most eight accepted requests per second across discovery and proof requests.
Large signer chains can produce fragmented UDP responses; loss falls back to
existing paths, not a weaker proof.

Verification requires a fresh outstanding nonce, a valid owner signer proof
whose Noise key matches the pinned host, and equality between the signed IP and
the observed response source. The source must lie on a current connected prefix,
excluding 0.0.0.0/8, loopback, multicast, 240.0.0.0/4, and each prefix's network
and broadcast addresses (except point-to-point /31 and host /32 prefixes).
Successful verification creates a 30-second permission for that exact IP and
TCP port. Its dial method fixes `/ws`, preserves any caller policy, and performs
the ordinary pinned Noise handshake. It never authorizes a relay connection.
The TypeScript proof exposes a guarded anonymous dial method: it rechecks expiry
and caller-supplied current native prefixes, fixes the URL and pins the identity.
Returned URL text alone is not a private-dial authorization. Manual exceptions
and public-only remote dialing remain application policy.

Signing an advertisement, sharing public egress at a relay, or receiving a
multicast reply alone does not prove locality. The unicast challenge prevents a
sender which merely spoofs another local address from authorizing a TCP request
to that address. An attacker that can intercept or redirect that unicast traffic
can defeat this source-location assumption. A malicious node genuinely on-link
can authorize attempts to its own observed host and configured port; Noise pins
the identity but cannot undo the initial WebSocket HTTP request. A local attacker
can also suppress discovery; existing paths remain the fallback.
