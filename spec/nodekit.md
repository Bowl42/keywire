# nodekit helpers

nodekit is a library, not protocol: nothing here changes the wire. This
file states the behaviour of the helpers whose rules both an application
and its tests rely on.

## Endpoints

<!-- Source: go/nodekit/endpoints.go -->

A Node's record lists at most **6** endpoints (`MaxEndpoints`, roster.md),
each a `ws` or `wss` URL that `keywire.ValidEndpoint` takes (at most **128**
bytes, README.md). An application knows them from sources of its own (a
configuration, its listeners, its LAN addresses), which it computes and
orders itself; nodekit merges lists, and does not read files, listen, or
convert `http` URLs.

```go
const MaxEndpoints = 6

func MergeEndpoints(lists ...[]string) ([]string, error)
```

`MergeEndpoints` returns each list in its order, the lists in the order
given, each URL once at its first place (as exact strings: nodekit
normalises nothing), stopping at 6. The order of the lists is their
priority. Every entry of every list must be a URL `ValidEndpoint` takes,
or it is an error naming the entry by list and index (never by its text,
which may be any size); an application filters what it does not want to
publish before it merges. It allocates only the result.

The record is published with `Publisher.Set`, under its debounce (**5 s**)
and throttle (**10 s**); `Flush` signs at once.

Tests: order kept within and across lists; a repeat across lists kept
once, at its first place; the cap at 6 keeping the first lists' entries;
no lists giving none; an invalid entry refused, including one past the
cap; refusing a huge entry allocating no more than a small one.

## LAN endpoints

<!-- Source: go/nodekit/lan/endpoints.go -->

Package `nodekit/lan` builds the `LAN` source from what a Node listens on,
so that nodekit itself links no LAN code:

```go
const MaxEndpointAddrs = 64

func Endpoints(scheme, host string, addrs []netip.Addr, port uint16, path string) ([]string, error)
func (a Advert) Endpoints() ([]string, error)
```

`Endpoints` returns, in this order and without repeats:
`scheme://host.local:port/path` when `host` is not empty, then each IPv4
address, then each IPv6 one as `scheme://[addr]:port/path`, each group in
the order given. `scheme` is `ws` or `wss`, as the listener serves. An IPv4 address mapped into IPv6 is taken as IPv4.
Addresses that are invalid, unspecified, loopback, multicast, IPv6
link-local or zoned are skipped: a URL from another device cannot reach
them. Each URL must pass `ValidEndpoint`, or it is skipped.

Errors, checked first: a `scheme` other than `ws` or `wss`; more than 64 addresses; a `host` that is not one
DNS label of 1 to 63 lowercase letters, digits and hyphens without a
hyphen first or last (it is given without `.local`); `port` 0; a `path`
that does not start with `/`, is longer than 64 bytes, or does not make
a URL keywire takes. The result stops at 64 URLs, in the order above
(with a host and 64 addresses, the last address gives way); it is one
list for `nodekit.MergeEndpoints`, which caps what is published at 6. `Advert`'s address count is checked before its addresses
are copied, here and in `Advertiser.Set`.

`Advert.Endpoints` is the advertisement's own: `ws` (LAN discovery dials
an advertisement over ws), its host name (`kw-` and the first 16 hex
digits of its key), `Addrs`, `Port` and `Path`, after the checks
`Advertiser.Set` makes.

Tests: the order and every kind of skipped address; 4in6 unmapped;
repeats once; no host; `wss`; each refusal, a bad scheme included; the
longest host fitting under either scheme; a host and 64 addresses giving
64 URLs that feed `nodekit.MergeEndpoints`; an
`Advert` of 2^20 addresses refused with bounded allocation; `Advert.Endpoints` under its host
name, and refusing an advertisement `Set` would refuse.

## Guest rosters

<!-- Source: go/nodekit/guest_rosters.go -->

A Node serving guests needs a `keywire.GuestRosterStore` (guest.md, Guest
Network revocations). nodekit keeps one in a directory, one file per
tracked Network:

```go
func GuestRosterDir(dir string) keywire.GuestRosterStore
```

- `dir` must exist; nodekit does not create it. Each tracked Network is
  the file `<id>.json`, `<id>` its NetworkID in 64 lowercase hex digits,
  in the roster file's form (`RosterFile`: `{"version":1,"records":[...]}`,
  read strictly, at most 2048 records, the file bounded before it is
  read). `Save` replaces it atomically with a file readable only by its
  owner, as every nodekit file (`internal/jsonfile`); a Network saved with
  no records has `"records":[]`.
- `Networks` lists the directory: every `<id>.json` is a tracked Network.
  A leftover of an interrupted `Save` (`<id>.json.` and a suffix) is
  skipped; any other entry, or a file not in its form, is an error, so
  that `keywire.New` fails rather than track less than was saved.
- `Load` of a Network with no file is an error wrapping
  `keywire.ErrGuestRosterMissing`: a tracked Network whose file was lost
  fails closed, and its guests are refused. `Delete` removes the file, and
  is no error when there is none.
- It keeps nothing in memory: every call reads or writes the directory.

Tests: save, load, list and delete round trips; a missing file failing to
load, and a Node refusing a revoked guest (and every other guest of that
Network) once the file is lost after the guest roster left memory; a restart listing what
was saved; a leftover temporary file skipped; a stray file, a malformed
file and an oversized file refused with bounded allocation; delete of an
absent Network.

## TypeScript devices

<!-- Source: ts/packages/keywire/src/nodekit/ -->

`@openvandra/keywire/nodekit` keeps a device of a Network and runs a `Client` as it.

```ts
class KeptDevice {
  static open(store: DeviceStore, nowMs?: number): Promise<KeptDevice | undefined>;
  static of(d: StoredDevice, records: Uint8Array[], store: DeviceStore, nowMs: number): Promise<KeptDevice>;
  static from(keypair: Keypair, d: DeviceInfo, records: Uint8Array[], store: RecordStore, nowMs: number, domain?: string, signer?: Signer): KeptDevice;
  signer(): Signer | undefined;
  signStatement(purpose: string, data: Uint8Array): Promise<Statement>;
  standing(nowMs?: number): Standing;
  status(nowMs?: number, lapsingMs?: number): Status;
  watch(f: (s: Status) => void, opts?: WatchOptions): () => void;
  watchRoster(f: () => void): () => void;
  client(opts: KeptClientOptions): Client;
  forget(): Promise<void>;
}
type DeviceInfo = { network: Uint8Array; node: Uint8Array; url: string };
interface RecordStore { saveRecords(r: Uint8Array[]): Promise<void>; clear(): Promise<void> }
interface DeviceStore extends RecordStore { load(); save(d: StoredDevice, r: Uint8Array[]) }
function pairDevice(target: PairTarget, opts: PairDeviceOptions): Promise<KeptDevice>; // opts.signal, opts.signing
```

- `from` takes a keypair the application holds itself, as one it
  imported. The device has its grant (a member record) from its Node by
  some means of the application's rather than by pairing. The store keeps
  only its records; the keypair is the application's to keep. Keys are
  checked: a 32-byte public key, NetworkID and Node key.
- Standing is always what the roster says. A device the roster does not
  admit is admitted by no device of the Network, so nodekit has no
  standing of its own to override it: a Node admits a device by granting
  it in the roster (`Roster.Grant`).
- `watchRoster` calls `f` after each roster change a Client of the device
  made: owners, Node records, members, names, revocations, renewals. `f`
  reads `device.roster`. `watch` and `watchRoster` together are at most
  **64** at once; one more throws `RangeError`. What a watcher throws goes
  to the Client's `onError`, and keeps neither the other watchers nor the
  save from going on.
- `pairDevice`'s `signal`, like `pair`'s and `pairRelay`'s
  (`PairOptions.signal`), aborts the pairing until the Node has accepted
  the device; the call then rejects with `signal.reason`, and nothing is
  kept. Once the Node has accepted, the device is admitted: an abort only
  cuts the roster pull short, and the device is kept with its
  credentials as its records.

Tests: a device from an imported keypair standing "ok", hearing of
another device's pairing through its Client, its records kept and
cleared; a key the roster lacks "expired"; malformed keys refused; the
shared bound of 64; a throwing watcher going to `onError` with the others
still told; an abort while the Node decides rejecting with the reason and
closing the path; an abort before the pairing opening no path; an abort
after acceptance keeping the pairing.
