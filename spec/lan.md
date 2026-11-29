# LAN discovery

<!-- Source: go/nodekit/lan/advertise.go, go/nodekit/lan/discover.go -->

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
