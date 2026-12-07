# LAN discovery

<!-- Source: go/nodekit/lan/advertise.go, go/nodekit/lan/discover.go, go/nodekit/lan/datagram.go -->

A Node may advertise itself on its local network over multicast DNS
(RFC 6762) as a DNS-SD service (RFC 6763), for devices there to find it and
knock. Discovery is optional; nothing else in keywire depends on it. An
advertisement proves nothing: the knock's handshake shows whether the
device found holds the key advertised.

## Service type

The application names its service type, `_name._tcp`, where `name` is 1 to
15 of `a-z`, `0-9` and `-`, with at least one letter, and no `-` first,
last, or beside another. keywire names none.

## Advertisement

- **Instance and host name**: `kw-` and the first 16 hex digits of the
  Node's static key; the host is that name in `local.`. Two Nodes may share
  a display name; they never share an instance.
- **SRV port**: the port at which the Node takes knocks.
- **A records**: the IPv4 addresses listed below.
- **TXT**, in this order:

| Entry | Value |
|---|---|
| `v=1` | Version; always first |
| `net=` | NetworkID, 64 lowercase hex digits |
| `key=` | Node's static key, 64 lowercase hex digits |
| `path=` | URL path at which it takes knocks: `/`, then the path characters of the URL grammar (README.md), 64 bytes at most |
| `addrs=` | 1 to 12 IPv4 addresses, comma separated, each in its one spelling, all private, link-local or in 100.64.0.0/10 |
| `name=` | Node's name, a name as identity.md defines it |
| `network=` | Network's name, a name; absent if it has none |

## Reading one

A device reads an advertisement of its service type only if its first TXT
entry is `v=1`, every other entry has an `=`, no key appears twice, and the
entries above are valid as stated (`network=` may be absent). Entries with
other keys are left alone: later versions may add them. Anything else
passes the advertisement over.

Of the addresses listed, and the one the A record resolved, the device
takes the first on one of its own IPv4 networks (not that network's own
address, unless its prefix is /31 or /32), or else the first local one, and
knocks at `ws://addr:port` + `path`. It reports at most 32 Nodes from one
search, one per static key.

## Datagram discovery

Where multicast DNS does not get through, a device may also ask by UDP.
The application names an IPv4 multicast group, in 224.0.0.0/24 or
239.0.0.0/8, and the UDP port a Node answers at; keywire names neither. A
Node that answers listens at that port on every address, joined to the
group on each interface that takes multicast.

### Query

Exactly 1024 bytes: `kwq1`, a 16-byte random nonce, the service type's
length in one byte and the service type, then zeros. A device sends it once
by multicast (TTL 1) to the group at the port on each of its interfaces, and
once by unicast to each host of each of its local IPv4 networks: the whole
network when its prefix is /22 or longer, else the /24 holding the device's
address, never a network's own or broadcast address, nor any of a /31 or
/32; 1024 hosts in all at most. It sends at most 64 before pausing, and may
ask at up to 4 ports.

### Answer

A Node answers a query only if it is 1024 to 1500 bytes, starts `kwq1` and
names its service type, and only if it came from a local network address
(see Reading one) or loopback. It answers to the query's source alone, at
most 4 times a second to one source and 256 times a second in all. The
answer is never larger than the query: `kwa1`, the query's nonce, the port
at which the Node takes knocks as two bytes big-endian, then the
advertisement's TXT entries above, in that order, each as a DNS character
string (its length in one byte, then its bytes), with no escapes; 1024
bytes in all at most.

A device reads an answer only if it carries its query's nonce and every
entry is whole, at most 16 entries, and came from a local network address
or loopback. It reads the entries as an advertisement's, with the answer's
source address as the address the A record resolved, and reports Nodes as
from a search, one per static key; one also found by multicast DNS is
reported as that found it.
