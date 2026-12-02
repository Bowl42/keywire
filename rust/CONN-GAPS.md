# Connection audit (incomplete)

Inventory extracted from the Go source. This is not a completed behavioral audit: unchecked limits, refusals, and test parity must be reviewed before closing the task.

## go/app.go

Exported declarations:
- `const MaxApp = 64`
- `func ValidApp(app string) bool {`

`identity::valid_app` enforces 1–64 bytes of lowercase ASCII letters, digits,
period, hyphen and underscore. Existing identity and Noise tests cover valid
and refused names and application-bound prologues.

## go/network.go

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
eligible owner connections, with bounded races and cancellation. Relay
dialing remains absent and is concurrent work. The owner forwarding service
now implements admission, limits, cancellation, revocation and bidirectional
piping between existing device connections. Direct dials can retain a peer
not yet in the local roster, subject to a configurable bound. They survive
unrelated roster changes, become admitted when their grant arrives, and end
on revocation. `accept_any_stream` and `peer_connections` expose their optional
connection-time metadata. The existing `accept_stream` refuses streams from
such connections because its return type requires an admitted `Peer`; Go
returns a peer with an unknown role. Roster sync remains concurrent work.
`Network::serve_path` and `AcceptPermit::serve_path` tie an incoming path to
a caller-supplied shutdown future, including handshake cancellation and
closing an established connection, as the Go HTTP request context does.
Further options and error parity require audit.

## go/network_node.go

Exported declarations:
- None found by declaration scan.

Rust implementation exists in the assigned modules; detailed options, limits, behaviors and tests remain to be audited.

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

Rust has connected, path, peers, and watch; detailed behavior still needs comparison.

## go/network_probe.go

Exported declarations:
- None found by declaration scan.

Existing paths are probed before ranking. When the bounded probe pool is
occupied, pending peer rankings are now coalesced in a bounded queue instead
of being discarded. The saturation regression test covers a blocked probe to
one peer while a second peer acquires duplicate connections. Relay probing
remains part of the absent relay integration.

## go/network_race.go

Exported declarations:
- None found by declaration scan.

The bounded race now implements direct head start, early indirect fallback,
per-attempt deadlines, cancellation and late completion. Owner dialing races
direct endpoints against eligible forwarding nodes; member dialing races
forward requests and resets the losers. Automatic relay dialing is absent.

## go/network_watch.go

Exported declarations:
- None found by declaration scan.

Rust implementation exists in the assigned modules; detailed options, limits, behaviors and tests remain to be audited.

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

Roster sync belongs to concurrent work; connection-side integration needs review.

## go/handshake.go

Exported declarations:
- None found by declaration scan.

Rust implementation exists in the assigned modules; detailed options, limits, behaviors and tests remain to be audited.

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
revocation. Forwarded-handshake tests additionally cover credential admission,
unknown identities and handshake timeout. Lifecycle tests cover both carriers,
network closure, requester revocation, nested closure and slot reuse; a target
reachable only through another node is refused. A mixed saturation test holds
31 established connections and one handshake against the shared carrier limit. Relay integration remains open.
Other options and error behavior still need comparison.

## go/peers.go

Exported declarations:
- None found by declaration scan.

Rust implementation exists in the assigned modules; detailed options, limits, behaviors and tests remain to be audited.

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
corruption, deadline and closure. Pairing and guest integration remain open.

## go/msg_path.go

Exported declarations:
- None found by declaration scan.

The Path trait sends and receives bounded messages and exposes direct socket
loopback views. WebSocket and framed streams implement it; cancellation and
close behavior is covered in their integration tests.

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

Rust implementation exists in the assigned modules; detailed options, limits, behaviors and tests remain to be audited.

## go/hostsecret_unix.go

Exported declarations:
- None found by declaration scan.

Rust implementation exists in the assigned modules; detailed options, limits, behaviors and tests remain to be audited.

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
reader; a test verifies a later binary message remains readable. Detailed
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
Integration with forwarding and relays remains open.
