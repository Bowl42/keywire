# Connection audit (incomplete)

Inventory extracted from the Go source. This is not a completed behavioral audit: unchecked limits, refusals, and test parity must be reviewed before closing the task.

## Follow-up findings

- Mux resets now have a bounded queue independent of other control frames,
  so a full control queue cannot discard a reset. A regression test fills the
  control queue and checks that the writer sends the reset.
- Automatic owner dialing includes advertised relays and rotates through them
  across failed rounds. On-demand owner dialing races all advertised relays;
  integration tests use a dead first relay and a reachable second relay.
  A failed relay attempt retains its URL and underlying error in the
  unreachable error chain.
- `connection_fuzz.rs` covers the pairing request, roster frame and relay path
  seed cases in `go/fuzz_test.go`, including invalid lengths and unknown
  protobuf fields. It also covers the encrypted credential and relay hello
  seeds in `go/handshake_fuzz_test.go`, checking that admission is tied to the
  authenticated key and that the empty guest hello is refused.
- The direct-dial credential-chain test starts the receiver with an empty
  roster, sends a delegated owner's member grant, and checks both peer
  metadata and admission after reopening the receiver's store. Removing the
  dialer's credentials causes the test to fail.
- `accept_stream` accepts peers unknown at connection time and reports their
  authenticated key, unknown role, and route in `StreamPeer`. The older
  `accept_any_stream` retains its optional admitted-peer metadata.
- `peers` includes a live peer unknown at connection time, with its unknown
  role and route, matching Go's presence reporting. Direct and forwarded
  connections are covered.
- Two independent member devices sharing one key retain both of their
  inbound connections, as in `TestDeviceConnectionsAreNotRedundantPaths`.
- `TestConnectionsToOneKeyAreBounded` is covered with three independent
  member processes sharing a key and a limit of two: the oldest connection
  closes and the two retained connections both carry streams. The test fails
  if eviction is delayed until the limit has already been exceeded.
- When two busy paths are already draining, a better incoming path no longer
  causes a third busy local path to drain. The path-ranking integration test
  reproduces this case and fails with the earlier retirement logic.
- Rejected carried paths are explicitly closed, and their accept permits are
  released. Network shutdown and expiration of a dispatched handshake also
  explicitly close the path, even when a custom path does not close on drop.
  Regression tests cover both direct and relayed outbound paths and an
  incoming responder stalled while writing its reply.
- Relay status reports the live session's measured RTT; the relay network
  regression waits for a measurement and compares it with the session value.
- `Stream::drain` now follows the Go behavior: plain streams return
  immediately, while compressed streams honor the write deadline. Tests cover
  an expired deadline, a reset plain stream, and a blocked compressed queue.
- Roster sync receives all batches before calling `Backend::apply_sync` and
  documents the atomicity requirement, but the library does not provide an
  implementation for the persistent roster store. Implementing that backend
  requires a store operation that applies all chunks to one private snapshot,
  saves once and publishes once while holding the roster mutation lock.
- Overlapping network-change notifications coalesce probes for the same relay
  registration, without repeatedly pinging a responsive registration while a
  different relay is silent. Replacement sessions retain their own probe; a
  regression holds one relay silent and checks the responsive relay's ping count.
- Network-change probes cover tracked device connections, guest relay carriers,
  and configured relay-manager registrations, with silent relay regressions.
  Registration snapshots currently use a temporary watch, so probing these
  registrations is skipped if all 16 watch slots are occupied. On-demand
  manager sessions are also absent from this watch. A bounded manager snapshot
  independent of watch slots is needed to finish matching
  `TestNetworkChangedProbesConnectionsAndRelays`.
- The remaining entries below are the previous inventory, not a completed
  audit. Statements about relay, roster sync, pairing and guest work being
  absent or concurrent may be stale and must be verified against current code.

## go/app.go

Exported declarations:
- `const MaxApp = 64`
- `func ValidApp(app string) bool {`

`identity::valid_app` enforces 1–64 bytes of lowercase ASCII letters, digits,
period, hyphen and underscore. Existing identity and Noise tests cover valid
and refused names and application-bound prologues. The Go app boundary cases
and a device handshake between different applications are covered by
`connection_app.rs`.

## go/network.go

The roster watch limit is exercised at network level: exhausting all 64
slots refuses another network, and both closing a network and dropping its
last handle release a slot for a replacement. Failed extension attachment
also releases its roster watch in the existing attachment regression.

Exported declarations:
- `type Limits struct {`
- `func DefaultLimits() Limits {`
- `type Config struct {`
- `type Network struct {`
- `func New(cfg Config) (*Network, error) {`
- `const StatusIncompatible = int(wspath.StatusIncompatible)`
- `func (n *Network) ServeHTTP(w http.ResponseWriter, r *http.Request) { n.serve(w, r, false) }`
- `func (n *Network) Knocks() http.Handler {`
- `func (n *Network) Close() error {`

Forwarded mux streams can now be authenticated and tracked with their carrier
identity; path selection and retirement rank direct, forwarded, then relayed
connections. Owner and member dialing can request forwarding over existing
eligible owner connections, with bounded races and cancellation. Owner dialing
also uses advertised relays through an attached relay manager. The owner forwarding service
now implements admission, limits, cancellation, revocation and bidirectional
piping between existing device connections. Direct dials can retain a peer
not yet in the local roster, subject to a configurable bound. They survive
unrelated roster changes, become admitted when their grant arrives, and end
on revocation. `accept_any_stream` and `peer_connections` expose their optional
connection-time metadata. `accept_stream` returns a `StreamPeer` with an
unknown role for these connections. Roster sync still needs a persistent
backend with atomic multi-batch application.
`Network::serve_path` and `AcceptPermit::serve_path` tie an incoming path to
a caller-supplied shutdown future, including handshake cancellation and
closing an established connection, as the Go HTTP request context does.
Further options and error parity require audit.

## go/network_node.go

Exported declarations:
- None found by declaration scan.

Rust races direct WebSocket, forwarding and relay paths. Detailed options,
limits, behaviors and tests remain to be audited. The Go unreachable-error
regression is covered with a refused direct endpoint and a forwarding owner:
the returned unreachable error retains the target and forwarding refusal.

## go/network_accept.go

No source file at this path; acceptance is implemented in network.go.

## go/network_latency.go

No source file at this path; latency is exposed by Conn and Network presence.

## go/network_presence.go

Exported declarations:
- `func (n *Network) Connected(key Key) bool {`
- `type Path struct {`
- `func (n *Network) Path(key Key) Path {`
- `type PeerState struct {`
- `func (n *Network) Peers() []PeerState {`
- `func (n *Network) Watch(ctx context.Context, f func([]PeerState)) {`

Rust has connected, path, peers, and watch. Presence includes peers unknown at
connection time, as Go does; tests cover their direct and forwarded paths.
The silent-owner test checks that an unresponsive path stops being selected
without closing the connection, that recovery notifies the watcher, and that
a newly available relay path replaces it after an unanswered probe. Relay RTT
reporting is covered separately. `TestWatchFollowsPeers` is covered with a
watch across connection and disconnection, checking the peer key, direct path,
establishment time and offline state. Further watch and latency behavior still
needs comparison.

## go/network_probe.go

Exported declarations:
- None found by declaration scan.

Existing paths are probed before ranking. When the bounded probe pool is
occupied, pending peer rankings are now coalesced in a bounded queue instead
of being discarded. The saturation regression test covers a blocked probe to
one peer while a second peer acquires duplicate connections. Network-change
probes also cover guest relay carriers and configured manager registrations;
on-demand sessions and exhausted manager watch slots still need handling.

## go/network_race.go

Exported declarations:
- None found by declaration scan.

The bounded race now implements direct head start, early indirect fallback,
per-attempt deadlines, cancellation and late completion. Owner dialing races
direct endpoints against eligible forwarding nodes; member dialing races
forward requests and resets the losers. Automatic owner dialing tries one relay
per round in rotation; on-demand owner dialing races the advertised relays.

## go/network_watch.go

Exported declarations:
- None found by declaration scan.

Owner connections use the shorter node keepalive interval. The watcher marks
silent owner paths unavailable, notifies presence subscribers on changes in
either direction, and wakes the owner dialer when a path first goes silent.
`passive_network_watches_silent_owner_paths_and_recovery` covers silence,
recovery, watcher notification and replacement by a newly available path.

## go/conn.go

Exported declarations:
- `type ResetError = mux.ResetError`
- `const CodeCancel = mux.CodeCancel`
- `type Conn struct {`
- `func (c *Conn) Peer() Peer {`
- `func (c *Conn) RTT() time.Duration { return c.sess.RTT() }`
- `func (c *Conn) OpenStream(ctx context.Context, opts ...StreamOption) (*Stream, error) {`
- `func (c *Conn) Compression() bool { return c.features&featureEncodings != 0 }`
- `func (c *Conn) Loopback() bool { return c.loopback }`
- `func (c *Conn) AcceptStream(ctx context.Context) (*Stream, error) {`
- `func (c *Conn) Close() error {`
- `func (c *Conn) Done() <-chan struct{} { return c.sess.Done() }`
- `func (c *Conn) Err() error { return c.sess.Err() }`
- `func (r *records) ReadRecord(ctx context.Context) ([]byte, error) {`
- `func (r *records) WriteRecord(ctx context.Context, b []byte) error {`
- `func (r *records) Close() error { return r.path.Close() }`

Rust implementation exists in the assigned modules; detailed options, limits, behaviors and tests remain to be audited.

## go/conn_roster.go

Exported declarations:
- `func (n *Network) SyncRoster(ctx context.Context, key Key) error {`

The explicit sync API selects a tracked connection and rejects self and
unavailable targets. Tests exercise cancellation, waiting for all record
batches, the three-node ring and revocation. Unit tests cover the Go slot-wait
timeout; an integration test covers cancellation and slot reuse. The
persistent atomic backend described above is still missing.

## go/handshake.go

Exported declarations:
- None found by declaration scan.

The legacy IK dialer test sends an empty, malformed, and otherwise valid
feature-bearing second-message payload, checking that only the empty reply is
accepted when features were not offered. Pairing and knock handshakes now
cover the Go second-message payload refusal end to end, checking that a
refused response never produces a third message or displays a code. Encrypted
credential seed cases cover admission of the authenticated key. Further behavior and test parity remain to
be audited.

## go/peer.go

Exported declarations:
- `type Stream struct {`
- `func (s *Stream) Peer() Peer { return s.peer }`
- `func (s *Stream) Read(p []byte) (int, error) {`
- `func (s *Stream) Write(p []byte) (int, error) {`
- `func (s *Stream) Drain() error {`
- `func (s *Stream) CloseWrite() error {`
- `func (s *Stream) Close() error {`
- `func (s *Stream) Reset(code uint64) {`
- `func (s *Stream) SetDeadline(t time.Time) error {`
- `func (s *Stream) SetReadDeadline(t time.Time) error { return s.st.SetReadDeadline(t) }`
- `func (s *Stream) SetWriteDeadline(t time.Time) error {`
- `func (n *Network) AcceptStream(ctx context.Context) (*Stream, error) {`
- `func (n *Network) OpenStream(ctx context.Context, key Key, opts ...StreamOption) (*Stream, error) {`
- `func (n *Network) OpenExtensionStream(ctx context.Context, key Key, service byte, opts ...StreamOption) (*Stream, error) {`
- `func (n *Network) Connect(ctx context.Context, url string, key Key) error {`

Rust implements direct connections, stream opening and bounded round-robin
acceptance. Streams queued on a closed or evicted connection are discarded
before acceptance; regression tests cover closure before asynchronous
cleanup and eviction. Integration tests also exercise fair acceptance across
two independently connected peers. Established forwarded streams support
authenticated handshakes, carrier identity and path ranking; automatic owner
dialing can upgrade them to direct. Member and owner forwarding requests are
implemented over existing owner carriers. Incoming service 3 is registered before
the mux reader starts, checks current owner admission and the one-hop rule, and
bounds forwarded connections per carrier and pending handshakes. Admission
checks the carrier independently of local admission, as in Go; outgoing forward
requests follow the same rule while refusing an untracked carrier. Tests cover
success, carrier closure, refusal, saturation, and slot recovery. Carrier
selection uses the connection's route even when the target was unknown at
connection time and admitted later. Serving
service 2 on forwarding nodes checks owner and requester admission, enforces
per-connection and per-network limits, opens the target's service 3, and pipes
both directions until closure or revocation. Tests exercise two-member traffic,
refusals, one-hop enforcement, saturation, timeout, slot recovery and target
revocation. `TestForwardTargetTimeoutAndTruncation` is covered for both a short
target followed by EOF and an incomplete target that exceeds the setup deadline;
both cases require a remotely originated cancel reset. Forwarded-handshake
tests cover credential admission, unknown identities, handshake timeout and
cancellation both before forwarding status and after the handshake starts. Each
cancellation case checks that the carrier stream is reset. Lifecycle tests cover both carriers,
network closure, requester revocation, nested closure and slot reuse; a target
reachable only through another node is refused. A mixed saturation test holds
31 established connections and one handshake against the shared carrier limit. Relay integration remains open.
Other options and error behavior still need comparison.

Plain application-stream empty reads now wait for data, EOF or an error as
Go's mux stream does, without consuming data; compressed empty reads return
immediately. A regression checks both encodings, deadline and EOF behavior.
The lower-level Rust `AsyncRead` implementation retains its empty-buffer
convention.

## go/peers.go

Exported declarations:
- None found by declaration scan.

Automatic owner dialing and relay rotation are implemented. Go also offers
WebRTC upgrades over indirect paths, including delayed, bounded and retried
offers for members. Rust has no WebRTC path or signaling implementation, so
those upgrades and their tests are still missing. Detailed behavior and test
parity for the remaining peer dialer also require audit. A regression based on
`TestPeerDialerCloseCancelsAttempt` verifies that network shutdown interrupts
an automatic dial stalled during WebSocket upgrade and closes its socket; it
fails if the dial ignores shutdown. Unlike Go's blocking `Close`, Rust's
synchronous `close` signals asynchronous workers rather than joining them.
`TestPeerDialerUnlessPassive` is covered through an advertised endpoint: a
passive network starts no automatic dial, including after a network-change
notification, while an explicit stream open still connects and carries data.
The test fails if passive mode starts the automatic scheduler.

## go/extension.go

Exported declarations:
- `type Extension struct {`
- `func (c *Conn) Admitted() (local, remote Role, ok bool) {`
- `func (c *Conn) OpenExtensionStream(ctx context.Context, service byte, opts ...StreamOption) (*Stream, error) {`
- `func (c *Conn) AcceptExtensionStream(ctx context.Context) (*Stream, byte, error) {`

Services 16–255 are unique and require a handler; core streams use the mux
service table. Rust covers attach failure, role feeds, lifecycle ordering,
revocation, compressed streams, and bounded concurrent serving. Guest extension
acceptance remains part of the guest integration. An initially unknown dialed
peer is refused until admitted; the first subsequent incoming extension starts
the connected callback before serving, and closing invokes the ended callback.
Role-feed refreshes read the roster under the feed lock, preventing concurrent
notifications from restoring an older snapshot after a newer one.
Network extension handlers now retain a shared per-connection permit until
the handler returns, including after a peer resets its stream. A regression
covers refusal across services, continued progress of the first handler, and
reuse after it returns. Guest server dispatch still needs the same handler
lifetime bound in `guest_server.rs`; its current mux stream limit releases a
slot when a stream resets even if its handler remains active. Network dispatch
uses handler permits independently of the mux's total stream bound, so a handler
that returns with its stream still open releases its extension slot; a regression
keeps that stream open while another handler starts.

## go/service.go

Exported declarations:
- None found by declaration scan.

Core service handlers are registered on prepared mux sessions before their
reader starts. The mux service timeout defaults to five seconds; services 2
and 3 are respectively the forwarding request and forwarded path protocols.

## go/features.go

Exported declarations:
- None found by declaration scan.

IK feature intersection, legacy empty payloads, strict credentials and reply
decoding, and loopback view and proof checks are implemented in connection,
noise and compress. Their valid and refused vectors and connection handshake
tests cover the supported IK path; pairing and guest handshakes remain theirs.
The network handshake also has a save-failure regression: credentials that
cannot be persisted are refused without publishing the roster change.

## go/stream_compress.go

Exported declarations:
- `var ErrCompression = errors.New("keywire: malformed compressed data")`
- `var ErrCompressionMemory = errors.New("keywire: no room within Limits.CompressionMemory to decode a compressed stream")`
- `type CompressionMode uint8`
- `type StreamOption func(*streamOptions)`
- `func WithCompression() StreamOption {`
- `func (s *Stream) Compressed() bool { return s.wr != nil }`
- `func (s *Stream) SetWriteCompression(on bool) {`

Connection streams implement optional block encoding, write-side toggling,
bounded memory, deadlines and malformed-data resets. Compression vectors and
the connection stream tests cover plain and encoded traffic, memory refusal,
corruption, deadline and closure. The Go mixed-feature cases are covered in
both stream directions; a raw-wire test verifies that compression-off cannot
be overridden by a caller on a compressed stream opened by the peer. Both
tests fail when their respective feature intersection or off-policy check is
removed. `TestCompressionGuest` and `TestCompressionPaired` are covered
against the Go peer with compression enabled and disabled. The guest test
exchanges 70,000 bytes and the paired test exchanges 5,000 bytes; both fail
if stream compression selection is disabled.

## go/msg_path.go

Exported declarations:
- None found by declaration scan.

The Path trait sends and receives bounded messages and exposes direct socket
loopback views. WebSocket and framed streams implement it; cancellation and
close behavior is covered in their integration tests. The encrypted record
transport also refuses and closes a custom path that reports a message length
greater than its supplied buffer, before attempting decryption; a regression
uses a valid full-sized ciphertext with an invalid reported length.

## go/framed_stream.go

Exported declarations:
- `func (p *framedStream) ReadInto(ctx context.Context, buf []byte) ([]byte, error) {`
- `func (p *framedStream) ReadPooled(ctx context.Context, get func() []byte) ([]byte, error) {`
- `func (p *framedStream) Write(ctx context.Context, b []byte) error {`
- `func (p *framedStream) Close() error {`

`path::FramedStream` bounds lengths before reading bodies, closes on failure or
cancellation, serializes writes and resets mux-backed paths. The Go round-trip,
oversize, truncation, cancellation and nested-connection cases are covered.
Rust requires a caller-provided receive buffer and refuses a frame exceeding it;
the additive `receive_pooled` API provides Go's grow-on-demand behavior,
obtaining a buffer only after validating the wire length. The generic `Path`
trait still requires a sufficiently large receive buffer.

## go/errors.go

Exported declarations:
- None found by declaration scan.

Rust implementation exists in the assigned modules; detailed options, limits, behaviors and tests remain to be audited.

## go/signer.go

Exported declarations:
- `type Signer struct{ private ed25519.PrivateKey }`
- `func NewSigner(seed [32]byte) Signer { return Signer{private: ed25519.NewKeyFromSeed(seed[:])} }`
- `func (s Signer) Public() [32]byte {`
- `func GenesisNetwork(pub [32]byte, ds ...Domain) NetworkID {`

The existing identity::Signer derives Ed25519 keys from a seed, and roster
network_id derives the domain-separated genesis ID. Identity and roster vectors
cover signing keys, domains and identifiers.

## go/hostsecret.go

Exported declarations:
- None found by declaration scan.

Rust lazily loads or creates one 32-byte file and caches the result, including
failure. The host name is bound into loopback proofs. The Unix test covers
concurrent creators, permissions and short files, matching the core of Go's
`TestHostSecret`. An empty configured host name resolves lazily from the
operating system, and lookup failure permits an empty name as in Go. A real
loopback handshake verifies the name resolution, and a unit test checks that
a failed file load stays cached. Rust bounds host names to 255 bytes, unlike Go.
On Unix platforms using XDG cache paths, an empty cache setting falls back to
the home cache, while a nonempty relative setting disables the default secret,
matching `os.UserCacheDir`; a unit test covers these cases without changing the
process environment.

## go/hostsecret_unix.go

Exported declarations:
- None found by declaration scan.

Rust checks regular-file type, exact size and group/other permission bits,
creates a private temporary file and atomically links it into place. The Unix
creation and refusal test covers these paths, but does not exercise every
possible filesystem failure.

## go/hostsecret_windows.go

Exported declarations:
- None found by declaration scan.

Rust now creates protected Windows ACLs and checks owner, user, SYSTEM and
Administrators entries, rejecting null and other allowing ACLs. The Windows
tests are cross-compiled but have not been executed on Windows. This uses safe
windows-permissions and winsafe wrappers rather than calling windows-sys or
windows directly; non-Unicode Windows paths are refused by the creation wrapper.

## go/internal/wspath/wspath.go

Exported declarations:
- `const Subprotocol = "keywire.v1"`
- `const StatusIncompatible websocket.StatusCode = 4002`
- `var ErrReplaced = errors.New("another process registered with the same key")`
- `var ErrIncompatibleVersion = errors.New("keywire: incompatible version: the peer speaks another keywire version")`
- `type Conn struct {`
- `func (c *Conn) Loopback() (local, remote netip.AddrPort, ok bool) {`
- `func Accept(w http.ResponseWriter, r *http.Request, maxMessage int) (*Conn, error) {`
- `func RefuseOtherVersion(w http.ResponseWriter, r *http.Request) bool {`
- `func Dial(ctx context.Context, url string, maxMessage int) (*Conn, error) {`
- `func (c *Conn) ReadInto(ctx context.Context, buf []byte) ([]byte, error) {`
- `func (c *Conn) ReadPooled(ctx context.Context, get func() []byte) ([]byte, error) {`
- `func (c *Conn) Read(ctx context.Context) ([]byte, error) { return c.ReadInto(ctx, nil) }`
- `func (c *Conn) Write(ctx context.Context, b []byte) error {`
- `func (c *Conn) Close() error { return c.ws.CloseNow() }`
- `func (c *Conn) CloseReplaced() error { return c.ws.Close(statusReplaced, "replaced") }`

Rust path/websocket.rs implements WebSocket paths. The relay message bound
was previously rejected; it now accepts 65569 bytes while a direct path
still uses its selected 65537-byte bound. The replaced-registration close
operation now sends status 4001, waits for the peer's response and bounds
both close-handshake phases. Tests cover the response, timeout and a pending
reader. Text messages are refused without closing the path, matching the Go
reader; a test verifies a later binary message remains readable. Direct pairing
and relayed pairing now report an incompatible-version close as the same
distinct network error as a direct device dial; end-to-end WebSocket regressions
cover both handshakes and their caller-visible errors. Relay manager acquisition
still converts dial failures to strings, losing the error type needed to match
the relay-registration part of `TestDialToldIncompatibleVersion`. Detailed
behavior still needs comparison.

## go/internal/peers/peers.go

Exported declarations:
- `const MaxOwners = 32`
- `type Key = [32]byte`
- `type Owner struct {`
- `type Scheduler struct {`
- `func New(self Key, now func() time.Time, random func() float64) *Scheduler {`
- `func (s *Scheduler) Update(owners []Owner) {`
- `func (s *Scheduler) Closed(key Key) {`
- `func (s *Scheduler) ResetAll() {`
- `func (s *Scheduler) Due() ([]Round, time.Time) {`
- `func (s *Scheduler) Complete(key Key, success bool) {`
- `type Round struct {`
- `func (r *Round) Next(success bool) (string, bool) {`

Rust peer_scheduler implements bounded scheduling and Go-compatible endpoint
selection, including URL escape and host validation. Its Go backoff, roster
churn, ordering, connection close and indirect upgrade tests are covered.
Connection closures now also enter a bounded, coalescing scheduler queue,
including closures before a live state has been observed. Unit tests check
backoff and queue bounds, and an integration test checks a rapidly closing
owner does not trigger immediate repeated dials.
Integration with relay scheduling now includes alternating relays and
on-demand racing, as covered by the network relay regression tests. Each new
indirect upgrade and each newly closed owner draws its own retry jitter, as in
Go; a scheduler test uses opposite jitter values and verifies their different
due times. Further comparison with the peer-dialer Go tests remains open.
