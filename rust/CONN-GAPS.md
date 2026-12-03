# Connection audit (incomplete)

Inventory extracted from the Go source. This is not a completed behavioral audit: unchecked limits, refusals, and test parity must be reviewed before closing the task.

## Follow-up findings

- The two remaining unmapped test functions concern WebRTC upgrades and offer
  lifetime. The lead assigned WebRTC to its dedicated agent and instructed this
  worktree not to change that work; coverage remains to be confirmed there.
- Token verification now exercises correctly signed malformed payloads, every
  envelope byte, credential bounds, foreign signers, and a formerly authorized
  owner removed from the supplied roster. Signing tests cover invite and share
  lifetime rules, including default and explicit expirations.
- Extension tests exercise callbacks on both sides, refusal of unclaimed
  services, reopening after a closed or draining connection, and the race
  where the selected connection starts draining before opening the stream.
- Pairing tests verify default and explicit membership terms and restore the
  returned credentials into a fresh roster for both members and owners.
- Streams are accepted over connections initiated by both an owner and a
  member; roster watchers can read the roster and stop receiving changes.

- `Host::serve_connection` supports caller-managed HTTP connections with the
  same bounded host capacity. After relay closure it returns HTTP 503, covering
  Go's still-callable handler while listener-managed serving stops on closure.
  Removing the closed-relay check makes the health-request regression fail.
- The network-wide forwarding limit is exercised with a live pipe held on
  one carrier and a second requester on another. Resetting the first pipe
  releases the slot. Increasing the limit in the constructor made this test
  fail, confirming that it detects the bound.
- Relay discovery service ordering is tested with a blocked registration
  callback; removing the registration callback makes the test fail. A guest
  session is separately refused service 6 without reaching that callback.

- The Go roster scanner's eight checked-in fuzz seeds are read directly by
  `roster_scan_go_fuzz_seeds_are_canonical_or_refused`, including all six
  record kinds and the non-minimal and truncated forms. The compression
  deflater seed exercises both orders of the normal and fast block encoders.
  Mutations that refuse a valid record kind or break fast encoding fail the
  respective tests.
- Pairing rejects non-pairing handshake patterns before invoking approval;
  the regression covers unknown wire patterns and the known device and guest
  patterns. Accepting the relay pattern as a device header makes it fail.
- Roster credential tests now cover members at the maximum owner-chain depth
  and just beyond it. Revocation retention tests also cover an old revocation
  referenced by a later owner grant; mutations to those boundaries fail the
  corresponding tests.
- Pairing keepalive intervals outside Go's duration range are refused before
  creating a timer. The interval regression covers zero, the first excessive
  value and the maximum Rust duration; removing that check makes it fail.
- `leaving_during_approval_cancels_the_wait_without_granting` exercises Go's
  `TestPairingWaitEndsWhenDialerLeaves` through a pairing exchange. Aborting
  the dialer drops the approval future promptly and leaves the roster without
  a grant. Disabling the responder's disconnect watcher makes the test fail.
- `stopping_keepalives_ends_a_pending_wait` covers the wait behavior in Go's
  `TestPairingWaitEndsWhenKeepalivesStop`: regular keepalives sustain a wait
  past several idle intervals, and stopping them ends it while the path stays
  open. Disabling the keepalive sends makes the test fail.
- Go's `TestInboxDropsTheStreamsOfAClosedConnection` is covered by the inbox
  unit test with two connections sharing one peer key and a third connection
  on a different key. The integration test also checks a closed connection's
  queued streams are not returned before asynchronous cleanup completes.
- Go's incompatible WebSocket close during a fragmented message is covered by
  `incompatible_close_during_fragmented_message_is_distinct`; separate network
  tests cover direct dialing and direct and relayed pairing.
- `member_dial_asks_every_connected_owner` covers Go's
  `TestMemberDialAsksEveryNode` with two owners and two members. The first
  owner cannot reach the target and does not answer, while the second forwards
  a stream; the test fails if member dialing asks only the first owner. Both
  endpoints report the same forwarding owner, and traffic travels in both
  directions.
- The relay registration service test covers each refused service in Go's
  `TestOpenRelayServiceRefusesOtherServices`, as well as service 6, a stale
  registration, and a registration owned by another manager.
- Reapplying an unchanged relay URL while its dial is in backoff does not
  start another attempt. The retry test checks ten notifications and fails if
  reconfiguration bypasses backoff, covering that part of Go's
  `TestRelayClientBackoffAndCancellation`.
- `direct_owner_dial_succeeds_without_opening_a_relay` covers Go's
  `TestConnDirectSuccessSkipsRelay`: an advertised direct path succeeds and
  is reused without opening the advertised relay. The test fails when the
  direct-path head start is removed.
- The relay URL seed test also covers every path in Go's
  `TestRelayURLNetworkStrict`, including mixed-case hex, non-hex text,
  queries, trailing slashes, and lengths on either side of the network ID.
  The relay client test covers `TestCheckURLErrorIsBounded` with an invalid
  scheme and a one-megabyte URL, checking the error remains under 256 bytes.
- `Relay::new` now replaces zero relay limits and timeouts with Go's defaults
  before validating and allocating. Unit tests cover every zero field, custom
  settings, mismatched keys and unrepresentable limits. `Config::random`
  provides Go's fresh-key behavior explicitly; `Config::new` retains the
  Rust API's caller-supplied key.
- Shared dial errors retain the wrapped network error as their immediate
  standard error source. A regression traverses an unreachable error, its
  forwarding context, and its busy cause, including the direct unreachable
  case; previously the transparent wrapper skipped the unreachable error.
- Network construction refuses a relay pairing bound above Tokio's semaphore
  capacity, before a relay registration could panic; the maximum supported
  value remains accepted. This is a Rust runtime bound absent from Go.
- `network::Config::stun` carries the configured STUN addresses; both normal
  and custom-clock constructors refuse invalid, duplicate, and excessive
  entries, and retain up to eight valid addresses. The strict configuration
  regression covers the Go cases and canonical IPv6 and port boundaries.
- A network-level regression covers the roster-change reset in Go's
  `TestPeerDialerSchedulesRoundsAndCancels`: after an endpoint refuses the
  first attempt, a new member grant causes another attempt before the normal
  backoff expires. Other scheduling and cancellation cases have separate tests.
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
- The persistent roster implements `Backend::apply_sync`: it retries records
  across batches on a private snapshot under the mutation lock, persists once,
  and publishes and notifies once after a successful save. Tests cover a failed
  save, cross-batch signer dependencies and a multi-frame sync exchange.
- A guest handshake takes its separate guest slot before releasing the ordinary
  pending-handshake slot, including direct and relayed dispatch. A stalled
  guest reply leaves the ordinary slot available while retaining the guest slot;
  regressions cover direct, relayed and pre-dispatched first messages.
- Invite service requests check the closed protobuf field counts before
  decoding. The Go oversized name-record case now verifies that, after decoder
  initialization, refusing five maximum-sized records performs no allocations.
  Invite tests also refuse a forged name proof and check that an excessive
  request ends the stream before the application handler is called. Anonymous
  clients refuse name proofs locally without spending their invite attempt;
  a regression checks that a later valid redemption succeeds. The invite
  runtime tests also exercise valid, absent, forged and other-network name
  proofs and verify the handler sees only accepted requests.
- Overlapping network-change notifications coalesce probes for the same relay
  registration, without repeatedly pinging a responsive registration while a
  different relay is silent. Replacement sessions retain their own probe; a
  regression holds one relay silent and checks the responsive relay's ping count.
- Network-change probes cover tracked device connections, guest relay carriers,
  and configured and on-demand relay-manager sessions. A bounded manager
  snapshot avoids consuming a watch slot; a regression fills every watch slot
  and checks both configured and on-demand silent sessions are probed.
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
unknown role for these connections. The persistent roster backend applies
multi-batch synchronization atomically.
`Network::serve_path` and `AcceptPermit::serve_path` tie an incoming path to
a caller-supplied shutdown future, including handshake cancellation and
closing an established connection, as the Go HTTP request context does.
Further options and error parity require audit.

## go/network_node.go

Exported declarations:
- None found by declaration scan.

On-demand owner dials race all advertised endpoints, eligible owner
forwarders, and relays. Member dials race eligible owners for the first
accepted forward before starting the end-to-end handshake; the shared
handshake timeout covers both stages, and losing streams are reset. The race
uses caller-configured head start and per-path timeouts, bounded by roster
limits. Tests cover endpoint races, conflict refusal, unavailable members,
forwarding and relay paths, cancellation and shared dials. A conflict regression
checks both signing-key orderings when the local owner shares a node ID with
another owner, including the self-versus-conflict error precedence. The unreachable
error regression uses a refused direct endpoint and a forwarding owner: the
returned error retains the target and forwarding refusal. Detailed error
parity beyond these cases remains open.

## go/network_accept_test.go

Acceptance is implemented in network.go. Rust integration tests exercise
streams arriving on multiple connections and round-robin acceptance across
peers, including discarding streams from closed and evicted connections.

## go/network_latency_test.go

Latency is exposed by Conn and Network presence. Existing tests cover relay
RTT, independent processes using one device key, ranking and draining paths.
`forwarded_streams_are_authenticated_and_ranked_by_path_class` covers the
ranking and busy-drain cap in `TestOwnersKeepTheBestConnection` and
`TestBetterConnectionWaitsWhileTooMuchIsGoingAway`;
`connections_from_independent_devices_with_one_key_are_retained` covers
`TestDeviceConnectionsAreNotRedundantPaths`. Relay manager coverage checks
that status reports its live session's measured RTT.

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
The silent-owner tests check that an unresponsive path stops being selected
without closing the connection, that active-network recovery notifies watchers,
and that a newly available relay path replaces a passive network's silent
path after an unanswered probe. Relay RTT
reporting is covered separately. `TestWatchFollowsPeers` is covered with a
watch across connection and disconnection, checking the peer key, direct path,
establishment time and offline state. A coalescing regression holds a watch
unread through connection, disconnection and reconnection, then verifies its
notification exposes the latest connected peer. A two-peer regression
connects in descending key order and checks that presence is sorted ascending.
A forwarding regression verifies that an initially unknown carrier admitted
later is not marked silent based on its later role, while a carrier known as
an owner at connection time is refused when silent. Further latency behavior
still needs comparison.

## go/network_probe.go

Exported declarations:
- None found by declaration scan.

Existing paths are probed before ranking. When the bounded probe pool is
occupied, pending peer rankings are now coalesced in a bounded queue instead
of being discarded. The saturation regression test covers a blocked probe to
one peer while a second peer acquires duplicate connections. Network-change
probes also cover guest relay carriers and configured and on-demand manager
sessions, including when all registration watch slots are occupied.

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

Owner connections use the shorter node keepalive interval. Active networks
periodically notify presence subscribers when owner silence changes and wake
the owner dialer when a path becomes silent. Passive networks select paths
using the same silence threshold but do not start that periodic watcher, as in
Go. The passive regression covers silence, recovery and replacement by a new
path; the active regression covers watcher notifications in both directions.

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

`Conn` exposes peer metadata, RTT, negotiated compression and loopback,
stream opening and acceptance, close notification and session errors. Peer
metadata is optional for connections to locally unknown devices. Connection
tests cover authenticated handshakes, application streams, compression
negotiation, malformed compressed data and nested framed transports. The
encrypted record transport enforces the wire message bound before decrypting.
Connection setup configures mux services before the reader starts, keeps the
negotiated feature bits and handshake hash, and closes the underlying path
when record I/O or decryption fails. Direct connection streams use their own
mux queue; network-tracked application streams are delivered through the
network inbox. The remaining error comparison is still open.

## go/conn_roster.go

Exported declarations:
- `func (n *Network) SyncRoster(ctx context.Context, key Key) error {`

The explicit sync API selects a tracked connection and rejects self and
unavailable targets. Tests exercise cancellation, waiting for all record
batches, the three-node ring and revocation. Unit tests cover the Go slot-wait
timeout; an integration test covers cancellation and slot reuse. The
persistent roster backend commits a complete exchange atomically.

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
`ik_credentials_are_refused_when_roster_persistence_fails` covers Go's
`TestIKPersistenceFailureRefuses` with a real persistent roster: it checks
that both handshakes fail, the save was attempted, the acceptor returns the
storage error, and the published and stored rosters remain unchanged.
The encrypted credential test also covers the known and unknown empty cases,
forged and other-network records, seventeen records, and malformed payloads
from `TestIKRosterCredentials`. A known peer's structurally valid but forged
record is ignored, matching Go's admission-before-merge rule.
The pairing credential vectors also exercise the complete roster verifier's
refusal of an extra malformed record and more than the allowed number of
otherwise valid records, alongside the wrong device, role, signer and chain
cases from `TestCheckPairCredentials`. The keepalive tests cover the
acknowledgement ordering in `TestWatchPairingTakesDoneOnlyAfterAck`.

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
31 established connections and one handshake against the shared carrier limit.
The relay server integration test carries an encrypted connection and application
stream through a relay, then verifies the preference for forwarded and direct
paths. A relay network integration test has a member request a one-hop forward
over its relayed owner connection and exchange data with another member. It
also reaches another owner over the relayed carrier and checks that the
forwarded connection cannot be used as a further hop, matching
`TestRelayedDeviceForwardedByItsNode`. It fails if relayed carriers are refused
or if the second-hop check is removed. A separate requester instance keeps
its only carrier stable while testing forwarding, avoiding a race with
retirement of redundant paths.
The forwarding target-status regression checks Go's remote not-admitted
refusal for the requester and forwarding node, and its unreachable refusal for
an admitted offline owner. Direct application opens to self still return the
local self-key error. Other options and error behavior still need comparison.

Plain application-stream empty reads now wait for data, EOF or an error as
Go's mux stream does, without consuming data; compressed empty reads return
immediately. A regression checks both encodings, deadline and EOF behavior.
The lower-level Rust `AsyncRead` implementation retains its empty-buffer
convention. The Go tests for simultaneous stream opens, unreachable members,
watch changes, closed-connection inbox entries and the per-key connection bound
are covered by network integration tests.

## go/peers.go

Exported declarations:
- None found by declaration scan.

Automatic owner dialing and relay rotation are implemented. Service 7 now
answers admitted devices' WebRTC offers with a negotiated data channel and an
authenticated IK handshake. Incoming offers have network-wide and
per-connection limits. Owner rounds race direct offers with their endpoints;
forwarded members retry offers with the Go delays and a network-wide limit.
Tests cover a real channel, malformed and concurrent offers, and automatic
upgrades of forwarded members and owners. A Rust offer to a Go peer also
establishes an authenticated channel and echoes 200 KiB over an application
stream, exercising multiple transport messages.
`Config::stun` accepts Go's maximum of eight distinct canonical
host-and-port addresses; `stun_addresses` combines them with the current
relay hosts, in order, without duplicates. Tests cover invalid and duplicate
configuration, the eight-server boundary, and relay configuration changes.
The transport gathers reflexive candidates on the data socket, with a shorter
wait once the first server replies. A live and a silent local STUN server test
the bound and verify the advertised port. Router mappings are requested for
the selected host candidate and released when the channel closes; network
changes clear the retry suppression. A fake PCP router exercises candidate
insertion, lease removal, refusal suppression and retry after a network change;
another test carries traffic over a channel with an active mapping. The
transport gathers on a bounded set of IPv4 and IPv6 interfaces. Tests cover
cross-interface gathering deadlines and a channel whose peer offers only IPv6.
An oversized offer is refused from its frame header before interface discovery,
DNS resolution or STUN traffic.
`Network::offers_rtc` implements the Go role and Noise-key offer ordering;
its test covers member-to-owner, two owners, two members and unknown keys.
Automatic offers use this ordering.
`RtcSignal` provides bounded four-byte-framed descriptions, refusing a
description over 16 KiB before reading its body. Tests cover both length
boundaries, malformed text, truncation and cancellation. The service is
connected to the data-channel transport.
`Network::accept_rtc_path` implements the authenticated IK handoff after a
data channel opens: it rejects other patterns and a key different from the
signaling peer before tracking the connection. Tests cover matching and
different admitted devices, unknown offerers, handshake saturation and
cancellation. Cleanup retains a handshake slot while closing a cancelled
path, bounding cleanup tasks as well as handshakes.
The data-channel driver retains a message when its bounded receive queue is
full, rather than closing a connection with a slow reader. Its regression
queues two messages before reading and verifies subsequent traffic.
A peer-dialer integration test covers automatic owner connection, bidirectional
roster sync, forwarding through either owner, and automatic reconnection after
the direct path closes.
A regression based on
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
reuse after it returns. Guest server dispatch also retains a shared handler
permit until the handler returns, including after a peer resets its stream.
Its regression covers refusal across services and reuse while a previous
handler's stream remains open. Network dispatch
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
tests cover the supported IK path. Pairing and guest handshakes also have
separate runtime and interoperability tests; their full Go test parity still
needs comparison.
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
obtaining a buffer only after validating the wire length. Pooled-read tests
check reuse and growth, including reuse for a maximum-sized message, refusal
before requesting a buffer, and that acquisition waits for the complete length
header. A concurrent-writer test forces partial
writes and verifies that complete messages remain distinct. The generic `Path`
trait still requires a sufficiently large receive buffer.

## go/errors.go

Exported declarations:
- None found by declaration scan.

Rust uses typed errors across the network, guest, forwarding, mux and path
modules. Forwarding errors preserve the target and underlying status, and
unreachable relay attempts retain their URL and cause. Integration tests
cover incompatible-version propagation and forwarding refusals; matching all
Go `errors.Is` cases to Rust's error chains remains to be audited.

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
preserves an incompatible-version close as a typed error; an end-to-end relay
handshake regression covers the registration case. Detailed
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
due times. The peer-dialer forwarding, sync and redial cases are covered by
`automatic_owner_peers_sync_forward_both_ways_and_redial`.

## Go test function inventory

One row per root-package and specified internal-package Go test or fuzz function. Fuzz mappings cover their checked-in seeds. `unmapped` means coverage still needs investigation; it is not a claim that functionality is absent. WebRTC is owned by the RTC agent.

Current inventory: 493 functions; 473 mapped, 18 outside scope or not applicable, 2 unmapped.

| Go file | Function | Rust coverage or status |
| --- | --- | --- |
| `go/admission_check_test.go` | `TestMembersLeaveOnceTheirGrantLapses` | `keywire/tests/network_direct.rs::member_expiry_is_applied_at_the_admission_check` |
| `go/anonymous_relay_test.go` | `TestAnonymousRelayAdmissionAndTarget` | `keywire/tests/guest_server_runtime.rs::{relay_admission_refuses_mixed_credentials_and_wrong_guest_binding,rust_relay_counts_anonymous_keys_as_one_grantee,guest_through_rust_relay_reaches_attached_node}`, `keywire/tests/guest_relay_runtime.rs::{relay_invite_handshake_binds_the_actual_noise_transcript,relay_guest_can_forward_only_to_its_token_node}` |
| `go/anonymous_relay_test.go` | `TestAnonymousConnectionsBoundAndRevoke` | `keywire/tests/guest_server_runtime.rs::anonymous_share_connections_are_limited_per_key_and_close_by_share` |
| `go/anonymous_test.go` | `TestAnonymousAdmission` | `keywire/tests/guest_server_runtime.rs::{anonymous_admission_binds_the_static_key_and_hides_ended_shares,relay_admission_refuses_mixed_credentials_and_wrong_guest_binding}` |
| `go/anonymous_test.go` | `TestAnonymousInviteIdentityAndData` | `keywire/tests/guest_invites.rs::invite_data_and_binding_are_checked_for_anonymous_and_network_guests`, `keywire/tests/guest_invite_runtime.rs::valid_invite_is_redeemed_and_bound_to_guest` |
| `go/anonymous_test.go` | `TestAnonymousInviteHelper` | `keywire/tests/guest_server_runtime.rs::anonymous_invite_redeems_once_for_verified_share` |
| `go/app_test.go` | `TestValidApp` | `keywire/tests/connection_app.rs::application_identifier_boundaries_and_prologue_binding` |
| `go/app_test.go` | `TestPrologueBindsApp` | `keywire/tests/connection_app.rs::different_applications_cannot_complete_a_device_handshake` |
| `go/compress_test.go` | `TestCompressedStream` | `keywire/tests/connection_ik.rs::compressed_stream_roundtrip_and_plain_blocks`, `keywire/src/compress/writer_budget_tests.rs::every_live_writer_is_counted_during_encoder_eviction` |
| `go/compress_test.go` | `TestCompressionMixed` | `keywire/tests/connection_ik.rs::compression_requires_both_peers_to_advertise_it` |
| `go/compress_test.go` | `TestCompressionHandshake` | `keywire/tests/compress_stream.rs::ik_reply_feature_negotiation_refuses_unstated_and_malformed_payloads` |
| `go/compress_test.go` | `TestLoopbackViews` | `keywire/tests/compress_loopback.rs::{views_round_trip_and_compare_both_socket_ends,claim_and_proof_validation,loopback_handshake_view_and_proof_follow_feature_negotiation}` |
| `go/compress_test.go` | `TestCompressionGuest` | `keywire/tests/connection_guest_compression.rs::guest_streams_negotiate_compression_and_exchange_multiple_blocks` |
| `go/compress_test.go` | `TestCompressionPaired` | `keywire/tests/connection_guest_compression.rs::paired_streams_negotiate_compression_with_go` |
| `go/compress_test.go` | `TestCompressionToggle` | `keywire/tests/connection_ik.rs::toggling_stream_compression_switches_between_plain_and_deflate_blocks` |
| `go/compress_test.go` | `TestCompressionBudget` | `keywire/src/compress/writer_budget_tests.rs::one_encoder_is_handed_between_streams_and_a_small_budget_uses_plain_blocks` |
| `go/compress_test.go` | `TestCompressionMalformed` | `keywire/tests/connection_ik.rs::malformed_compressed_stream_is_reset` |
| `go/compress_test.go` | `TestCompressionReadDeadline` | `keywire/tests/connection_ik.rs::compressed_read_deadline_preserves_partial_block` |
| `go/compress_test.go` | `TestCompressionCloseMidBlock` | `keywire/tests/connection_ik.rs::close_and_reset_interrupt_compressed_reads_mid_block` |
| `go/compress_test.go` | `TestCompressionLoopback` | `keywire/tests/connection_ik.rs::direct_loopback_requires_matching_proofs_and_auto_disables_compression` |
| `go/compress_test.go` | `TestCompressionOff` | `keywire/tests/connection_ik.rs::compression_off_cannot_be_overridden_on_a_peers_stream` |
| `go/compress_test.go` | `TestCompressionReceiveMemory` | `keywire/tests/connection_ik.rs::compression_memory_exhaustion_refuses_stream` |
| `go/compress_test.go` | `TestCompressionDecodeReleased` | `keywire/tests/connection_ik.rs::decoding_budget_is_released_for_every_stream_end`, `keywire/tests/compress_stream.rs::closing_reader_mid_body_releases_every_reservation` |
| `go/config_strict_test.go` | `TestConfigURLsStrict` | `keywire/tests/network_direct.rs::{direct_dial_rejects_noncanonical_urls_before_connecting,stun_configuration_is_strict_and_bounded}`, `keywire/tests/guest_server_runtime.rs::relay_source_refreshes_on_network_change_and_rejects_invalid_lists` |
| `go/config_strict_test.go` | `TestConfigKeysStrict` | `keywire/tests/network_direct.rs::strict_configuration_rejects_mismatched_roster_key_and_services` |
| `go/config_strict_test.go` | `TestConfigCompressionStrict` | `keywire/tests/network_direct.rs::strict_configuration_rejects_mismatched_roster_key_and_services` (invalid modes cannot be represented by the Rust enum) |
| `go/conn_roster_test.go` | `TestSyncRosterWaitsForFullExchange` | `keywire/tests/roster_revoke_live.rs::explicit_sync_waits_for_all_record_batches` |
| `go/conn_roster_test.go` | `TestSyncRosterCancellation` | `keywire/tests/roster_revoke_live.rs::cancelling_explicit_sync_resets_open_stream`, `keywire/src/roster_sync.rs::exchange_tests::slot_wait_times_out_and_automatic_exchange_skips_busy_session` |
| `go/conn_roster_test.go` | `TestSyncRosterSlotWaitIsBounded` | `keywire/src/roster_sync.rs::exchange_tests::slot_wait_times_out_and_automatic_exchange_skips_busy_session` |
| `go/domain_test.go` | `TestDomainIsolation` | `keywire/tests/domain_isolation.rs::domains_isolate_rosters_tokens_and_invite_proofs` |
| `go/domain_test.go` | `TestDomainValidation` | `keywire/tests/network_direct.rs::domain_validation_covers_ascii_boundaries_and_default` |
| `go/extension_guest_test.go` | `TestExtensionServesGuestWithShare` | `keywire/tests/guest_server_runtime.rs::guest_extensions_work_both_directions_and_require_share` |
| `go/extension_guest_test.go` | `TestExtensionRefusesInviteOnlyGuest` | `keywire/tests/guest_server_runtime.rs::guest_extensions_work_both_directions_and_require_share` |
| `go/extension_guest_test.go` | `TestGuestBoundsExtensionStreams` | `keywire/tests/guest_server_runtime.rs::guest_extension_streams_are_bounded` |
| `go/extension_test.go` | `TestNewTakesOnlyExtensionsOfTheirOwnServices` | `keywire/tests/network_direct.rs::{extensions_require_both_roles_and_support_compressed_streams,strict_configuration_rejects_mismatched_roster_key_and_services,failed_attachment_ends_previously_created_feeds,extension_attachment_reports_unadmitted_initial_role}`; absent handlers are unrepresentable |
| `go/extension_test.go` | `TestExtensionServesItsService` | `keywire/tests/network_direct.rs::{extension_echo_reports_both_lifecycle_roles_and_refuses_unclaimed_services,extensions_require_both_roles_and_support_compressed_streams}` |
| `go/extension_test.go` | `TestExtensionServesApartFromTheReadLoop` | `keywire/tests/network_direct.rs::{stalled_extension_handler_does_not_block_other_services,extension_limit_counts_handlers_after_stream_reset}` |
| `go/extension_test.go` | `TestNetworkOpensExtensionStreamsToAPeer` | `keywire/src/network/extension_open_tests.rs::selected_connection_going_away_is_replaced_before_extension_open`, `keywire/tests/network_direct.rs::opening_extension_redials_closed_and_draining_connections` |
| `go/forward_accept_test.go` | `TestForwardedHandshakeTimeout` | `keywire/tests/network_direct.rs::forwarded_handshake_times_out_and_rejects_unknown_identity` |
| `go/forward_accept_test.go` | `TestForwardedUnknownIdentityRejected` | `keywire/tests/network_direct.rs::forwarded_handshake_times_out_and_rejects_unknown_identity` |
| `go/forward_dial_test.go` | `TestForwardOverOutgoingCarrier` | `keywire/tests/network_direct.rs::forwarding_uses_a_direct_carrier_admitted_after_dialing` |
| `go/forward_dial_test.go` | `TestForwardCredentialsAdmitUnknownMember` | `keywire/tests/network_direct.rs::forwarded_handshake_merges_credentials_for_an_unknown_member` |
| `go/forward_dial_test.go` | `TestForwardDialCancellation` | `keywire/tests/network_direct.rs::owner_forward_requests_report_status_reset_and_connect_automatically` |
| `go/forward_dial_test.go` | `TestForwardSlotsReleasedAfterReset` | `keywire/tests/network_direct.rs::forwarded_connections_end_with_either_carrier_network_or_stream` |
| `go/forward_limits_test.go` | `TestForwardBusyPerConnection` | `keywire/tests/forward_node.rs::node_enforces_one_hop_and_per_connection_limit`, `keywire/tests/network_direct.rs::forwarding_service_reports_refusals_and_bounds_concurrent_requests` |
| `go/forward_limits_test.go` | `TestForwardBusyPerNetwork` | `keywire/tests/forward_node.rs::network_forward_limit_counts_live_pipes_across_connections`, `keywire/tests/network_direct.rs::forwarding_network_limit_and_setup_timeout_release_slots` |
| `go/forward_limits_test.go` | `TestForwardedAdmission` | `keywire/tests/network_direct.rs::{forwarded_service_rejects_member_carrier_and_full_handshakes,forwarded_service_rejects_a_node_forwarded_carrier}` |
| `go/forward_limits_test.go` | `TestForwardedLimitIncludesHandshakes` | `keywire/tests/network_direct.rs::forwarded_limit_counts_established_connections_and_handshakes_together` |
| `go/forward_limits_test.go` | `TestForwardedPendingLimit` | `keywire/tests/network_direct.rs::forwarded_service_rejects_member_carrier_and_full_handshakes` |
| `go/forward_limits_test.go` | `TestForwardTargetTimeoutAndTruncation` | `keywire/tests/network_direct.rs::forwarding_resets_truncated_and_timed_out_targets` |
| `go/forward_member_test.go` | `TestMemberDialsMemberThroughANode` | `keywire/tests/network_direct.rs::owner_forwards_between_members_and_revocation_resets_the_pipe` |
| `go/forward_member_test.go` | `TestNodeDialsMemberThroughAnotherNode` | `keywire/tests/network_direct.rs::owner_reaches_member_through_another_owner_and_reuses_connection` |
| `go/forward_member_test.go` | `TestMemberDialAsksEveryNode` | `keywire/tests/forward_node.rs::member_dial_asks_every_connected_owner` |
| `go/forward_member_test.go` | `TestMemberDialUnreachable` | `keywire/tests/network_direct.rs::member_dial_reports_unreachable_without_an_eligible_carrier` |
| `go/forward_member_test.go` | `TestMemberForwardRefusals` | `keywire/tests/network_direct.rs::{forwarding_service_reports_refusals_and_bounds_concurrent_requests,forwarded_service_rejects_member_carrier_and_full_handshakes,forwarded_service_rejects_a_node_forwarded_carrier,owner_does_not_forward_to_a_node_forwarded_target}`, `keywire/tests/forward_network.rs::member_forwards_through_owner_and_revocation_ends_the_forward` |
| `go/forward_member_test.go` | `TestMemberForwardedLimit` | `keywire/tests/network_direct.rs::forwarded_service_bounds_incomplete_handshakes_per_carrier` |
| `go/forward_member_test.go` | `TestMembersUpgradeToPeerToPeer` | unmapped |
| `go/forward_member_test.go` | `TestMemberOfferOutlivesItsForwardedConnection` | unmapped |
| `go/forward_member_test.go` | `TestOfferRule` | `keywire/tests/network_direct.rs::rtc_offer_order_follows_current_roles_and_noise_keys` |
| `go/forward_test.go` | `TestForwardEchoEncrypted` | `keywire/tests/forward_node.rs::forwarded_device_stream_remains_end_to_end_encrypted` |
| `go/forward_test.go` | `TestForwardTargetStatuses` | `keywire/tests/network_direct.rs::{forwarding_refuses_requester_and_forwarder_as_targets,forwarding_service_reports_refusals_and_bounds_concurrent_requests,owner_forward_requests_report_status_reset_and_connect_automatically}` |
| `go/forward_test.go` | `TestForwardRefusesAKeyItDoesNotAdmit` | `keywire/tests/network_direct.rs::forwarding_service_reports_refusals_and_bounds_concurrent_requests` |
| `go/forward_test.go` | `TestForwardHopLimit` | `keywire/tests/forward_network.rs::member_forwards_through_owner_and_revocation_ends_the_forward` |
| `go/forward_test.go` | `TestForwardLifetimes` | `keywire/tests/network_direct.rs::forwarded_connections_end_with_either_carrier_network_or_stream` |
| `go/framed_stream_test.go` | `TestFramedStreamRejectsOversizeBeforeBody` | `keywire/tests/connection_framed.rs::framed_rejects_oversized_header_before_reading_the_body` |
| `go/framed_stream_test.go` | `TestFramedStreamTruncated` | `keywire/tests/connection_framed.rs::framed_truncated_header_and_body_close_both_directions` |
| `go/framed_stream_test.go` | `TestFramedStreamRoundTrip` | `keywire/tests/connection_framed.rs::framed_round_trip_including_empty_and_maximum_messages` |
| `go/framed_stream_test.go` | `TestConnInsideFramedStream` | `keywire/tests/network_direct.rs::owner_carrier_accepts_forwarded_handshake_and_closes_it_with_carrier` |
| `go/framed_stream_test.go` | `TestFramedStreamCancellation` | `keywire/tests/connection_framed.rs::cancelling_blocked_framed_reads_and_writes_closes_the_path` |
| `go/framed_stream_test.go` | `TestFramedStreamRejectsOversizeWrite` | `keywire/tests/connection_framed.rs::framed_oversize_write_closes_the_path_without_sending` |
| `go/fuzz_test.go` | `FuzzReadPairRequest` | `keywire/tests/connection_fuzz.rs::pair_request_seed_round_trips_and_refuses_invalid_encodings` (seeds) |
| `go/fuzz_test.go` | `FuzzReadRosterFrames` | `keywire/tests/connection_fuzz.rs::roster_frame_fuzz_seeds_enforce_bounds` (seeds) |
| `go/fuzz_test.go` | `FuzzRelayURLNetwork` | `keywire/tests/connection_fuzz.rs::relay_path_fuzz_seeds_bind_the_network` (seeds) |
| `go/guest_accept_test.go` | `TestGuestInviteAccept` | `keywire/tests/guest_invite_runtime.rs::{valid_invite_is_redeemed_and_bound_to_guest,invite_service_reports_authentication_and_application_refusals}`, `keywire/tests/guest_invites.rs::invite_exchange_and_anonymous_share`, `keywire/tests/guest_server_runtime.rs::invite_service_allows_only_one_attempt_per_connection` |
| `go/guest_accept_test.go` | `TestGuestAcceptInviteHelper` | `keywire/tests/guest_invite_runtime.rs::{valid_invite_is_redeemed_and_bound_to_guest,guest_name_proofs_are_verified_before_inviting_the_application}`, `keywire/tests/guest_server_runtime.rs::anonymous_invite_redeems_once_for_verified_share` |
| `go/guest_accept_test.go` | `TestGuestInviteFrameLimit` | `keywire/tests/guest_invite_allocations.rs::excessive_invite_name_records_are_refused_before_allocation`, `keywire/tests/guest_invite_runtime.rs::oversized_frame_is_rejected_without_reading_body` |
| `go/guest_accept_test.go` | `TestGuestInviteBusyAndCancellation` | `keywire/tests/guest_server_runtime.rs::invite_gate_reports_busy_and_releases_when_guest_disconnects` |
| `go/guest_handshake_test.go` | `TestGuestHelloAdmission` | `keywire/tests/guest_hello.rs::hello_vectors`, `keywire/tests/guest_server_runtime.rs::{guest_limit_and_share_ended_are_enforced,invalid_application_grants_are_refused_without_changing_the_roster}` |
| `go/guest_handshake_test.go` | `TestGuestHandshakeLimit` | `keywire/tests/guest_server_runtime.rs::guest_handshake_capacity_refuses_excess_work` |
| `go/guest_handshake_test.go` | `TestGuestAuthenticationNeverCombinesWithLocalRoster` | `keywire/tests/guest_server_runtime.rs::guest_authentication_does_not_inherit_local_membership` |
| `go/guest_handshake_test.go` | `TestGuestHandshakeReleasesMemberSlot` | `keywire/tests/guest_server_runtime.rs::guest_handshake_moves_from_member_to_guest_capacity` |
| `go/guest_limits_test.go` | `TestGuestConnectionLimits` | `keywire/tests/guest_server_runtime.rs::{network_guest_revocation_disconnects_and_is_persisted,guest_limit_and_share_ended_are_enforced}` (negative limits are unrepresentable as Rust unsigned values) |
| `go/guest_limits_test.go` | `TestGuestCloseAndExpiry` | `keywire/tests/guest_server_runtime.rs::{anonymous_share_connections_are_limited_per_key_and_close_by_share,token_expiry_and_closing_one_share_leave_other_guests_alive,application_expiry_closes_guest_and_refuses_later_admission}` |
| `go/guest_limits_test.go` | `TestGuestRevokedDuringAdmission` | `keywire/tests/guest_server_runtime.rs::closing_share_during_admission_refuses_that_handshake_but_allows_later_redial` |
| `go/guest_limits_test.go` | `TestGuestExpirySources` | `keywire/tests/guest_server_runtime.rs::{network_guest_revocation_disconnects_and_is_persisted,token_expiry_and_closing_one_share_leave_other_guests_alive,application_expiry_closes_guest_and_refuses_later_admission}` |
| `go/guest_limits_test.go` | `TestAnonymousRedeemersCountAsOneGuest` | `keywire/tests/guest_server_runtime.rs::anonymous_invite_only_guests_share_a_connection_limit` |
| `go/guest_name_test.go` | `TestGuestInviteNameProof` | `keywire/tests/guest_invite_runtime.rs::{guest_name_proofs_are_verified_before_inviting_the_application,excessive_name_records_reset_the_request_before_the_handler}` |
| `go/guest_name_test.go` | `TestGuestInviteNameProofHelper` | `keywire/tests/guest_server_runtime.rs::anonymous_invite_redeems_once_for_verified_share`, `keywire/tests/guest_invite_runtime.rs::{guest_name_proofs_are_verified_before_inviting_the_application,excessive_name_records_reset_the_request_before_the_handler}` |
| `go/guest_name_test.go` | `TestInviteNameRecordsCountedBeforeAllocation` | `keywire/tests/guest_invite_allocations.rs::excessive_invite_name_records_are_refused_before_allocation` |
| `go/guest_relay_test.go` | `TestGuestRelayAdmission` | `keywire/tests/relay_admission.rs::{guest_hello_vectors_apply_relay_rules,network_guest_invite_proves_its_relay_handshake_and_identity}`, `keywire/tests/guest_server_runtime.rs::relay_admission_refuses_mixed_credentials_and_wrong_guest_binding` |
| `go/guest_relay_test.go` | `TestGuestRelayBoundsAndTarget` | `keywire/tests/guest_relay_runtime.rs::{relay_guest_slots_enforce_each_bound_and_release_on_drop,relay_guest_can_forward_only_to_its_token_node}`, `keywire/tests/guest_server_runtime.rs::{rust_relay_refuses_wrong_targets_unavailable_nodes_and_guest_overflow,rust_relay_forwards_guests_and_members_to_registered_owner}` |
| `go/guest_relay_test.go` | `TestGuestRelayEndToEnd` | `keywire/tests/guest_server_runtime.rs::guest_through_rust_relay_reaches_attached_node` |
| `go/guest_relay_test.go` | `TestGuestRelayLeavesMemberForwardingAvailable` | `keywire/tests/guest_server_runtime.rs::rust_relay_forwards_guests_and_members_to_registered_owner` |
| `go/guest_revocations_race_test.go` | `TestGuestRevocationMissingRecordsFailClosed` | `keywire/tests/guest_server_runtime.rs::lost_guest_roster_file_refuses_revoked_and_unrevoked_guests` |
| `go/guest_revocations_race_test.go` | `TestGuestRevocationUntrackedHandshakeRejudged` | `keywire/tests/guest_server_runtime.rs::network_guest_revocation_disconnects_and_is_persisted` |
| `go/guest_revocations_race_test.go` | `TestGuestRevocationPushHoldsItsOwn` | `keywire/tests/guest_server_runtime.rs::network_guest_revocation_disconnects_and_is_persisted` (Rust loads roster state lazily rather than retaining an evictable cache) |
| `go/guest_revocations_race_test.go` | `TestGuestRevocationPushAfterForgetAndRetrack` | `keywire/src/guest_server.rs::forget_race_tests::revocation_push_after_forget_and_retrack_is_refused` |
| `go/guest_revocations_test.go` | `TestGuestRevocationPushAccepted` | `keywire/tests/guest_server_runtime.rs::network_guest_revocation_disconnects_and_is_persisted` |
| `go/guest_revocations_test.go` | `TestGuestRevocationLiveClose` | `keywire/tests/guest_server_runtime.rs::network_guest_revocation_disconnects_and_is_persisted` |
| `go/guest_revocations_test.go` | `TestGuestRevocationOwnerRemove` | `keywire/tests/guest_server_runtime.rs::removing_guest_owner_closes_only_guests_admitted_by_that_owner` |
| `go/guest_revocations_test.go` | `TestGuestRevocationBatchRefusedWhole` | `keywire/tests/guest_rosters.rs::revocation_codes_and_admission_vectors`, `keywire/tests/guest_revocation_runtime.rs::refuses_invalid_length_before_body_and_keeps_prior_batch`, `keywire/tests/guest_server_runtime.rs::network_guest_revocation_disconnects_and_is_persisted` |
| `go/guest_revocations_test.go` | `TestGuestRevocationServiceRefused` | `keywire/tests/guest_server_runtime.rs::revocation_service_refuses_anonymous_and_invite_only_guests` |
| `go/guest_revocations_test.go` | `TestGuestRevocationSaveBeforeEffect` | `keywire/tests/guest_server_runtime.rs::network_guest_revocation_disconnects_and_is_persisted`, `keywire/tests/guest_rosters.rs::track_restart_full_and_forget` |
| `go/guest_revocations_test.go` | `TestGuestRevocationRestart` | `keywire/tests/guest_server_runtime.rs::network_guest_revocation_disconnects_and_is_persisted` |
| `go/guest_revocations_test.go` | `TestGuestRevocationLimit` | `keywire/tests/guest_server_runtime.rs::network_guest_revocation_disconnects_and_is_persisted` |
| `go/guest_revocations_test.go` | `TestGuestRevocationOverFullStore` | `keywire/tests/guest_rosters.rs::overfull_restarted_store_keeps_revocations_and_refuses_new_networks` |
| `go/guest_revocations_test.go` | `TestGuestRevocationForget` | `keywire/tests/guest_server_runtime.rs::network_guest_revocation_disconnects_and_is_persisted` |
| `go/guest_revocations_test.go` | `TestGuestRevocationStatements` | `keywire/tests/guest_rosters.rs::statement_proofs_against_tracked_networks` |
| `go/guest_revocations_test.go` | `TestGuestRevocationLoadFailsClosed` | `keywire/tests/guest_server_runtime.rs::network_guest_revocation_disconnects_and_is_persisted` |
| `go/guest_revocations_test.go` | `TestGuestRevocationInviteOnly` | `keywire/tests/guest_server_runtime.rs::network_guest_revocation_disconnects_and_is_persisted` |
| `go/guest_revocations_test.go` | `TestGuestRevocationAnonymousOnly` | `keywire/tests/guest_server_runtime.rs::anonymous_share_application_stream_and_close`, `keywire/tests/guest_rosters.rs::full_store_and_anonymous_only` |
| `go/guest_revocations_test.go` | `TestGuestRevocationConfig` | `keywire/tests/guest_behavior.rs::configuration_services_and_limits`, `keywire/tests/guest_rosters.rs::configuration_rejects_invalid_store_lists_and_network_limits` (negative limits cannot be represented) |
| `go/guest_revocations_test.go` | `TestGuestRevocationHookHoldsNoLock` | `keywire/tests/guest_server_runtime.rs::network_guest_revocation_disconnects_and_is_persisted` |
| `go/guest_revocations_test.go` | `TestGuestRevocationGuestPushingNothing` | `keywire/tests/guest_server_runtime.rs::network_guest_revocation_disconnects_and_is_persisted` |
| `go/guest_revocations_test.go` | `TestRevocationBatches` | `keywire/tests/guest_behavior.rs::revocation_batches_preserve_records_and_respect_count_and_frame_limits` |
| `go/guest_revocations_vectors_test.go` | `TestRevocationVectors` | `keywire/tests/guest_revocations.rs::revocation_vectors` |
| `go/guest_test.go` | `TestGuestConnection` | `keywire/tests/guest_server_runtime.rs::{guest_authentication_does_not_inherit_local_membership,anonymous_share_application_stream_and_close,network_guest_revocation_disconnects_and_is_persisted}` |
| `go/guest_vectors_test.go` | `TestGuestVectors` | `keywire/tests/guest_tokens.rs::token_vectors`, `keywire/tests/guest_hello.rs::hello_vectors` |
| `go/handshake_fuzz_test.go` | `FuzzAcceptCredentials` | `keywire/tests/connection_fuzz.rs::encrypted_credential_fuzz_seeds_only_admit_the_authenticated_peer` (seeds) |
| `go/handshake_fuzz_test.go` | `FuzzRelayHello` | `keywire/tests/connection_fuzz.rs::encrypted_relay_hello_fuzz_seeds_respect_authenticated_identity` (seeds) |
| `go/handshake_legacy_test.go` | `TestLegacyIKPayloads` | `keywire/tests/noise_behavior.rs::legacy_ik_payloads` |
| `go/handshake_payload_test.go` | `TestDialRefusesPayloadInMessage2` | `keywire/tests/connection_ik.rs::legacy_dial_refuses_payload_in_second_ik_message` |
| `go/handshake_payload_test.go` | `TestPairRefusesPayloadInMessage2` | `keywire/tests/pair_connection_exchange.rs::pairing_refuses_second_message_payload_before_sending_request` |
| `go/handshake_payload_test.go` | `TestCheckPairCredentials` | `keywire/tests/pair_connection_credentials.rs::signed_credential_fixtures_admit_the_expected_pairing_identity` |
| `go/handshake_payload_test.go` | `TestWatchPairingTakesDoneOnlyAfterAck` | `keywire/tests/pair_connection_wait.rs::keepalives_allow_a_long_wait_then_done`, `silence_and_premature_done_are_refused` |
| `go/handshake_roster_test.go` | `TestIKRosterCredentials` | `keywire/tests/connection_fuzz.rs::encrypted_credential_fuzz_seeds_only_admit_the_authenticated_peer`, `keywire/tests/network_direct.rs::direct_dial_sends_and_persists_the_full_credential_chain` |
| `go/handshake_roster_test.go` | `TestRosterRevokesAcceptedConnections` | `keywire/tests/network_direct.rs::accepted_peer_revoked_during_or_after_registration_is_closed` |
| `go/handshake_roster_test.go` | `TestRosterChangeClosesDialedConnections` | `keywire/tests/network_direct.rs::unknown_dialed_peer_stays_connected_until_revoked` |
| `go/handshake_roster_test.go` | `TestRosterWatchLifecycle` | `keywire/tests/roster_limits.rs::watcher_can_read_roster_and_stops_after_removal`, `keywire/tests/network_direct.rs::network_close_releases_a_bounded_roster_watch` |
| `go/handshake_roster_test.go` | `TestIKPersistenceFailureRefuses` | `keywire/tests/network_direct.rs::ik_credentials_are_refused_when_roster_persistence_fails` |
| `go/handshake_roster_test.go` | `TestNetworkRequiresRosterAndPairingSigner` | n/a: Rust Network Config requires a roster and pairing service construction requires a signer and approval callback |
| `go/handshake_roster_test.go` | `TestNetworkRosterWatchLimit` | `keywire/tests/network_direct.rs::network_roster_watchers_are_bounded_and_released_on_close` |
| `go/hostsecret_test.go` | `TestHostSecret` | `keywire/src/hostsecret.rs::concurrent_creation_and_refusals` |
| `go/hostsecret_windows_test.go` | `TestHostSecretACL` | `keywire/src/hostsecret.rs::creation_is_concurrent_and_acl_is_checked` (Windows) |
| `go/internal/compress/block_test.go` | `TestRoundTrip` | `keywire/tests/compress_stream.rs::mixed_plain_and_compressed_streams_round_trip_with_small_reads` |
| `go/internal/compress/block_test.go` | `TestWriteWhole` | `keywire/tests/compress_reserved.rs::reserves_before_writing_and_reports_completed_prefix` |
| `go/internal/compress/block_test.go` | `TestBudget` | `keywire/src/compress/writer_budget_tests.rs::every_live_writer_is_counted_during_encoder_eviction` |
| `go/internal/compress/block_test.go` | `TestBudgetRatio` | `keywire/tests/compress_stream.rs::handing_off_encoders_preserves_compression_ratio` |
| `go/internal/compress/block_test.go` | `TestBomb` | `keywire/tests/compress_stream.rs::inflation_stops_when_output_exceeds_claimed_size` |
| `go/internal/compress/block_test.go` | `FuzzReader` | `keywire/tests/compress_vectors.rs::blocks` (seeds) |
| `go/internal/compress/block_test.go` | `TestCloseMidBody` | `keywire/tests/compress_stream.rs::closing_reader_mid_body_releases_every_reservation` |
| `go/internal/compress/block_test.go` | `TestBudgetIdle` | `keywire/tests/compress_stream.rs::idle_encoder_returns_to_context_and_is_reused` |
| `go/internal/compress/block_test.go` | `TestSkipIncompressible` | `keywire/tests/compress_reserved.rs::incompressible_workloads_skip_deflate_and_compressible_workloads_recover` (deterministic comparable workloads) |
| `go/internal/compress/block_test.go` | `TestBudgetHoldsAll` | `keywire/tests/compress_stream.rs::idle_encoder_returns_to_context_and_is_reused` (Rust drops encoders rather than pooling their buffers) |
| `go/internal/compress/block_test.go` | `TestBudgetEmptyContext` | `keywire/tests/compress_reserved.rs::idle_encoder_with_no_history_leaves_no_context_charge` |
| `go/internal/compress/block_test.go` | `TestSkipCountsSentOnly` | `keywire/tests/compress_reserved.rs::skipped_plain_bytes_count_only_after_they_are_sent` |
| `go/internal/compress/deflate_test.go` | `TestDeflaterRoundTrip` | `keywire/tests/compress_stream.rs::mixed_deflater_blocks_round_trip_with_independent_inflater` |
| `go/internal/compress/deflate_test.go` | `TestDeflaterDictionary` | `keywire/tests/compress_stream.rs::encoder_round_trips_and_dictionary_reset` |
| `go/internal/compress/deflate_test.go` | `FuzzDeflater` | `keywire/tests/compress_stream.rs::deflater_fuzz_seed_round_trips_both_block_modes` (seed) |
| `go/internal/compress/deflate_test.go` | `TestDeflaterNumbers` | n/a: optional Go performance diagnostics without behavioral assertions |
| `go/internal/compress/encode_vectors_test.go` | `TestEncodeVectors` | `keywire/tests/compress_vectors.rs::encoder_vectors_match`, `keywire/tests/compress_vectors.rs::encoder_vectors_decode` |
| `go/internal/compress/queue_test.go` | `TestQueueQuiet` | `keywire/tests/compress_reserved.rs::burst_writes_coalesce_bounded_blocks_behind_a_stalled_write` |
| `go/internal/compress/queue_test.go` | `TestQueueCoalesces` | `keywire/tests/compress_reserved.rs::burst_writes_coalesce_bounded_blocks_behind_a_stalled_write` |
| `go/internal/compress/queue_test.go` | `TestQueueModes` | `keywire/tests/compress_reserved.rs::queued_compression_mode_changes_keep_plain_data_in_its_own_block` |
| `go/internal/compress/queue_test.go` | `TestQueueDeadline` | `keywire/tests/compress_reserved.rs::queued_write_deadline_keeps_its_accepted_prefix` |
| `go/internal/compress/queue_test.go` | `TestQueueCloseWrite` | `keywire/tests/compress_reserved.rs::concurrent_writes_queue_behind_a_quiet_blocked_write`, `keywire/tests/compress_reserved.rs::closing_discards_waiting_data_and_releases_memory_after_inflight_block`, `keywire/tests/compress_stream.rs::graceful_queue_shutdown_does_not_abort_stream` |
| `go/internal/compress/queue_test.go` | `TestQueueError` | `keywire/tests/compress_reserved.rs::queue_preserves_first_error_for_later_writes` |
| `go/internal/compress/queue_test.go` | `TestQueueBudget` | `keywire/tests/compress_reserved.rs::queue_counts_burst_memory_and_drain_keeps_data`, `keywire/tests/compress_reserved.rs::tight_budget_writes_in_caller_without_queue_reservation` |
| `go/internal/compress/queue_test.go` | `TestWriterBlocksAsEncoder` | `keywire/tests/compress_reserved.rs::writer_blocks_match_encoder_across_a_shared_context` |
| `go/internal/compress/queue_test.go` | `TestQueuePairs` | `keywire/tests/compress_reserved.rs::queue_encodes_pairs_with_a_single_bounded_helper`, `keywire/tests/compress_reserved.rs::only_one_queue_holds_a_connection_helper`, `keywire/tests/compress_stream.rs::mixed_deflater_blocks_round_trip_with_independent_inflater` |
| `go/internal/compress/queue_test.go` | `TestReaderBudget` | `keywire/tests/compress_stream.rs::reader_accounts_only_context_and_unread_output_after_decode`, `keywire/tests/compress_reserved.rs::reader_reclaims_idle_writer_encoder_for_a_block`, `keywire/tests/compress_stream.rs::budget_refuses_decoder_and_writer_falls_back_to_plain` |
| `go/internal/compress/queue_test.go` | `TestQueueNoIdleReservation` | `keywire/tests/compress_reserved.rs::empty_and_expired_writes_do_not_reserve_queue_memory` |
| `go/internal/compress/queue_test.go` | `TestQueueDrain` | `keywire/tests/compress_stream.rs::queue_drain_deadline_preserves_queued_data` |
| `go/internal/compress/skip_test.go` | `TestSkipRatios` | n/a: optional Go ratio diagnostics without behavioral assertions |
| `go/internal/compress/vectors_test.go` | `TestVectors` | `keywire/tests/compress_vectors.rs::blocks_stream_like_go_reader` |
| `go/internal/mux/buffer_test.go` | `TestBufferMatchesBytesBuffer` | n/a: Go-only chunk buffer; Rust uses standard VecDeque for stream bytes |
| `go/internal/mux/close_test.go` | `TestCloseDeliversWhatWasWritten` | `keywire/tests/mux_runtime.rs::graceful_close_delivers_queued_data` |
| `go/internal/mux/close_test.go` | `TestCloseDropsWhatComesUntilThePeerCloses` | `keywire/tests/mux_runtime.rs::close_discards_incoming_data_returns_credit_and_retires_streams` |
| `go/internal/mux/close_test.go` | `TestCloseEndsAWaitingWrite` | `keywire/tests/mux_runtime.rs::close_ends_a_write_waiting_for_stream_credit` |
| `go/internal/mux/close_test.go` | `TestDeadlines` | `keywire/tests/mux_runtime.rs::stream_deadlines_expire_and_can_be_cleared` |
| `go/internal/mux/encoding_test.go` | `TestEncodingByte` | `keywire/tests/mux_runtime.rs::service_routing_and_encodings` |
| `go/internal/mux/encoding_test.go` | `TestEncodingCoreServices` | `keywire/tests/mux_runtime.rs::core_service_never_carries_encoding_byte` |
| `go/internal/mux/encoding_test.go` | `TestEncodingWithout` | `keywire/tests/mux_runtime.rs::encoding_is_omitted_without_negotiation` |
| `go/internal/mux/encoding_test.go` | `TestEncodingSplit` | `keywire/tests/mux_runtime.rs::split_encoding_is_awaited_and_unknown_encoding_fails` |
| `go/internal/mux/encoding_test.go` | `TestEncodingAwaited` | `keywire/tests/mux_runtime.rs::closing_or_timing_out_between_service_and_encoding_refuses_stream` |
| `go/internal/mux/encoding_test.go` | `TestEncodingUnknown` | `keywire/tests/mux_runtime.rs::unknown_encodings_on_application_and_extension_close_the_session` |
| `go/internal/mux/encoding_test.go` | `TestReservePatient` | `keywire/tests/mux_runtime.rs::patient_reservation_waits_past_deadline_until_reset` |
| `go/internal/mux/encoding_test.go` | `TestReserve` | `keywire/tests/mux_runtime.rs::reserved_credit_times_out_returns_unused_bytes_and_resumes_after_read` |
| `go/internal/mux/frame_vectors_test.go` | `TestFrameVectors` | `keywire/tests/mux_frames.rs::frame_vectors` |
| `go/internal/mux/frame_vectors_test.go` | `TestWindowBeyondMaximum` | `keywire/tests/mux_window.rs::send_window_rejects_excess_and_overflow`, `keywire/tests/mux_runtime.rs::protocol_violations_close_session` |
| `go/internal/mux/fuzz_test.go` | `FuzzParseFrame` | `keywire/tests/mux_fuzz.rs::frame_seed_mutations_are_canonical_or_refused` (seeds) |
| `go/internal/mux/fuzz_test.go` | `FuzzSession` | `keywire/tests/mux_fuzz.rs::session_seed_records_answer_or_close` (seeds) |
| `go/internal/mux/goaway_test.go` | `TestGoAwayDrains` | `keywire/tests/mux_runtime.rs::goaway_follows_open_and_drains_after_streams_end` |
| `go/internal/mux/goaway_test.go` | `TestGoAwayFollowsOpens` | `keywire/tests/mux_runtime.rs::goaway_follows_open_and_drains_after_streams_end` |
| `go/internal/mux/goaway_test.go` | `TestIdleGoAwayEndsAtOnce` | `keywire/tests/mux_runtime.rs::idle_goaway_drains_both_sessions` |
| `go/internal/mux/mux_test.go` | `TestEchoLargerThanWindow` | `keywire/tests/mux_runtime.rs::echo_exceeding_stream_window` |
| `go/internal/mux/mux_test.go` | `TestWriterBlocksAtWindow` | `keywire/tests/mux_runtime.rs::writer_blocks_at_stream_window`, `keywire/tests/mux_runtime.rs::echo_exceeding_stream_window` |
| `go/internal/mux/mux_test.go` | `TestWiderWindows` | `keywire/tests/mux_runtime.rs::wider_stream_and_connection_windows_follow_credit_batches` |
| `go/internal/mux/mux_test.go` | `TestDataBeyondWiderWindow` | `keywire/tests/mux_runtime.rs::configured_wider_window_is_not_granted_before_consumption` |
| `go/internal/mux/mux_test.go` | `TestStreamLimit` | `keywire/tests/mux_runtime.rs::stream_limit_is_released_by_reset` |
| `go/internal/mux/mux_test.go` | `TestBacklogRefuses` | `keywire/tests/mux_runtime.rs::raw_accept_backlog_refuses_excess_stream` |
| `go/internal/mux/mux_test.go` | `TestResetReachesPeer` | `keywire/tests/mux_runtime.rs::remote_reset_preserves_code_and_origin` |
| `go/internal/mux/mux_test.go` | `TestResetBeforeOpenIsWrittenKeepsPeer` | `keywire/tests/mux_runtime.rs::reset_before_open_is_written_does_not_break_peer` |
| `go/internal/mux/mux_test.go` | `TestCloseUnblocksStreams` | `keywire/tests/mux_runtime.rs::closing_session_unblocks_pending_read_and_write` |
| `go/internal/mux/mux_test.go` | `TestKeepAliveTimeout` | `keywire/tests/mux_runtime.rs::silent_peer_times_out` |
| `go/internal/mux/mux_test.go` | `TestKeepAliveAnswered` | `keywire/tests/mux_runtime.rs::answering_keepalives_keeps_both_sessions_alive` |
| `go/internal/mux/mux_test.go` | `TestStalledPeerCloses` | `keywire/tests/mux_runtime.rs::stalled_connection_credit_closes_session` |
| `go/internal/mux/mux_test.go` | `TestSlowReaderNotStalled` | `keywire/tests/mux_runtime.rs::slow_readers_returning_credit_do_not_stall_session` |
| `go/internal/mux/mux_test.go` | `TestProtocolViolations` | `keywire/tests/mux_runtime.rs::protocol_violations_close_session`, `keywire/tests/mux_runtime.rs::data_beyond_stream_and_connection_windows_is_refused` |
| `go/internal/mux/mux_test.go` | `TestRefusalFloodCloses` | `keywire/tests/mux_runtime.rs::refused_open_flood_closes_session` |
| `go/internal/mux/mux_test.go` | `TestParseFrameRejectsMalformed` | `keywire/tests/mux_frames.rs::malformed_go_frame_cases_are_refused` |
| `go/internal/mux/mux_test.go` | `TestSmallWritesShareRecords` | `keywire/tests/mux_runtime.rs::small_writes_share_records` |
| `go/internal/mux/mux_test.go` | `TestResetReturnsConnectionCredit` | `keywire/tests/mux_runtime.rs::reset_returns_connection_credit` |
| `go/internal/mux/mux_test.go` | `TestRecordAfterCloseOpensNothing` | `keywire/tests/mux_runtime.rs::record_received_after_close_does_not_open_a_stream` |
| `go/internal/mux/mux_test.go` | `TestAfterClose` | `keywire/tests/mux_runtime.rs::session_closed_waits_and_also_resolves_after_close` (Rust uses an awaitable close notification instead of callbacks) |
| `go/internal/mux/mux_test.go` | `TestPreparedSessionReadsNothingBeforeStart` | `keywire/tests/mux_runtime.rs::prepared_session_does_not_accept_before_start` |
| `go/internal/mux/queue_test.go` | `TestQueue` | n/a: Go-only generic queue implementation; Rust uses the standard VecDeque |
| `go/internal/mux/rtt_test.go` | `TestRTTSamplesMatchingPongs` | `keywire/tests/mux_runtime.rs::rtt_ignores_mismatched_stale_and_duplicate_pongs` |
| `go/internal/mux/rtt_test.go` | `TestConcurrentProbesSharePing` | `keywire/tests/mux_runtime.rs::concurrent_probes_share_ping_and_measure_rtt` |
| `go/internal/mux/rtt_test.go` | `TestProbeTimeoutFailsSession` | `keywire/tests/mux_runtime.rs::probe_timeout_fails_session` |
| `go/internal/mux/rtt_test.go` | `TestCancelledProbeLeavesSessionAlive` | `keywire/tests/mux_runtime.rs::cancelled_probe_keeps_session_alive` |
| `go/internal/mux/rtt_test.go` | `TestProbeSurvivesHeartbeatReplacement` | `keywire/tests/mux_runtime.rs::probe_survives_heartbeat_replacement` |
| `go/internal/mux/service_reply_test.go` | `TestServiceReplyAndClose` | `keywire/tests/mux_runtime.rs::service_reply_closes_write_direction` |
| `go/internal/mux/service_reply_test.go` | `TestServiceReplyWithoutCreditDoesNotBlockReadLoop` | `keywire/tests/mux_runtime.rs::service_reply_without_credit_refuses_without_blocking_reader` |
| `go/internal/mux/service_restrict_test.go` | `TestRestrictToRoster` | `keywire/tests/mux_runtime.rs::roster_restriction_resets_existing_and_refuses_other_services` |
| `go/internal/mux/service_test.go` | `TestServicesRejectAndKeepConnection` | `keywire/tests/mux_runtime.rs::unknown_services_are_reset_without_closing_application_connection` |
| `go/internal/mux/service_test.go` | `TestSilentServiceDoesNotBlockAccept` | `keywire/tests/mux_runtime.rs::silent_service_does_not_block_other_accepts` |
| `go/internal/mux/service_test.go` | `TestRegisteredServices` | `keywire/tests/mux_runtime.rs::registered_core_services_dispatch_on_service_byte_alone` |
| `go/internal/mux/service_test.go` | `TestExtensionTableSharedBySessions` | `keywire/tests/mux_runtime.rs::extension_table_is_shared_by_sessions` |
| `go/internal/mux/service_test.go` | `TestExtensionTableTakesNoCoreService` | `keywire/tests/mux_runtime.rs::extension_table_is_shared_by_sessions` (Rust returns an error rather than panicking) |
| `go/internal/mux/service_test.go` | `TestServicesInstalledBeforeReading` | `keywire/tests/mux_runtime.rs::prepared_session_installs_handler_before_reading` |
| `go/internal/mux/service_test.go` | `TestPendingServicesShareBacklog` | `keywire/tests/mux_runtime.rs::pending_services_share_accept_backlog` |
| `go/internal/mux/service_test.go` | `TestServiceOpenCancellationWhileCreditExhausted` | `keywire/tests/mux_runtime.rs::cancelled_service_open_does_not_allocate_a_stream` |
| `go/internal/mux/service_test.go` | `TestPendingServicesRespectStreamLimit` | `keywire/tests/mux_runtime.rs::pending_service_counts_toward_stream_limit` |
| `go/internal/mux/service_test.go` | `TestServiceRefusalFloodIsBounded` | `keywire/tests/mux_runtime.rs::service_refusal_flood_closes_session` |
| `go/internal/noise/handshake_test.go` | `TestIK` | `keywire/tests/noise_behavior.rs::patterns_refusals_and_limits` |
| `go/internal/noise/handshake_test.go` | `TestXXpsk3` | `keywire/tests/noise_behavior.rs::patterns_refusals_and_limits` |
| `go/internal/noise/handshake_test.go` | `TestLimits` | `keywire/tests/noise_behavior.rs::patterns_refusals_and_limits` |
| `go/internal/noise/handshake_test.go` | `TestXX` | `keywire/tests/noise_behavior.rs::patterns_refusals_and_limits` |
| `go/internal/noise/handshake_test.go` | `TestTransportAllocatesNothing` | `keywire/tests/noise_allocations.rs::transport_in_place_does_not_allocate` |
| `go/internal/noise/vectors_test.go` | `TestVectors` | `keywire/tests/noise_vectors.rs::cacophony` |
| `go/internal/peers/peers_test.go` | `TestBackoffAndJitter` | `keywire/tests/peer_scheduler_go.rs::backoff_and_jitter` |
| `go/internal/peers/peers_test.go` | `TestSelectionResetAndRoundOrder` | `keywire/tests/peer_scheduler_go.rs::selection_reset_and_round_order` |
| `go/internal/peers/peers_test.go` | `TestOwnerLimitAcrossRosterChanges` | `keywire/tests/peer_scheduler_go.rs::roster_churn_preserves_inflight_limit` |
| `go/internal/peers/peers_test.go` | `TestConnectionCloseBackoff` | `keywire/tests/peer_scheduler_go.rs::close_backoff_resets_after_stability` |
| `go/internal/peers/peers_test.go` | `TestIndirectPeerIsSoonOfferedABetterPath` | `keywire/tests/peer_scheduler_go.rs::indirect_upgrade_and_owner_limits` |
| `go/internal/roster/credentials_test.go` | `TestCredentialParentSelection` | `keywire/tests/roster_limits.rs::credential_parent_prefers_shortest_then_highest_grant` |
| `go/internal/roster/credentials_test.go` | `TestCredentialDepthLimit` | `keywire/tests/roster_limits.rs::credential_depth_limit_and_member_grace` |
| `go/internal/roster/digest_test.go` | `TestSignerDigests` | `keywire/tests/roster_limits.rs::signer_digests_hash_sorted_retained_ids_and_latest_sequence` |
| `go/internal/roster/limits_test.go` | `TestBatchLimit` | `keywire/tests/roster_limits.rs::batch_and_member_limits_are_atomic` |
| `go/internal/roster/limits_test.go` | `TestEverOwnerLimit` | `keywire/tests/roster_limits.rs::removed_owner_does_not_free_ever_owner_capacity` |
| `go/internal/roster/limits_test.go` | `TestRetainedLimit` | `keywire/tests/roster_limits.rs::retained_record_limit_and_reverse_restore` |
| `go/internal/roster/limits_test.go` | `TestCurrentMemberLimit` | `keywire/tests/roster_limits.rs::batch_and_member_limits_are_atomic` |
| `go/internal/roster/limits_test.go` | `TestRevocationLimit` | `keywire/tests/roster_limits.rs::referenced_revocations_reach_the_limit_atomically` |
| `go/internal/roster/limits_test.go` | `TestUnreferencedRevocationLimit` | `keywire/tests/roster_limits.rs::revocation_limit_is_atomic` |
| `go/internal/roster/limits_test.go` | `TestMemberLifetimeLimit` | `keywire/tests/roster_limits.rs::member_lifetime_is_checked_during_scan_sign_and_apply` |
| `go/internal/roster/limits_test.go` | `TestRosterSizeIsRecordsTimesEnvelope` | `keywire/tests/roster_limits.rs::maximum_roster_size_matches_record_and_envelope_limits` |
| `go/internal/roster/merge_test.go` | `TestApplyAuthorization` | `keywire/tests/roster_limits.rs::membership_authorization_tracks_batch_owner_add_and_removal` |
| `go/internal/roster/merge_test.go` | `TestStickyRevoke` | `keywire/tests/roster_limits.rs::removed_owner_revocation_remains_sticky_until_unreferenced_retention_ends` |
| `go/internal/roster/merge_test.go` | `TestLatestExpiryAndEquivocation` | `keywire/tests/roster_limits.rs::member_selection_prefers_expiry_then_record_identifier` |
| `go/internal/roster/merge_test.go` | `TestAdmissionBoundary` | `keywire/tests/roster_limits.rs::member_grace_and_retention_boundaries` |
| `go/internal/roster/merge_test.go` | `TestCopies` | `keywire/tests/roster_limits.rs::input_records_owner_views_and_credentials_are_independent_copies` (owner views are immutable borrows in Rust) |
| `go/internal/roster/merge_test.go` | `TestDuplicatesAndRetention` | `keywire/tests/roster_limits.rs::duplicate_grants_do_not_change_state_and_expire_after_retention` |
| `go/internal/roster/merge_test.go` | `TestMergePermutation` | `keywire/tests/roster_limits.rs::permuted_multi_owner_batches_produce_identical_records_and_owners` |
| `go/internal/roster/merge_test.go` | `TestOwnerNoiseCannotBecomeMember` | `keywire/tests/roster_limits.rs::removed_owner_noise_cannot_fall_back_to_a_member_grant` |
| `go/internal/roster/merge_test.go` | `TestOwnerDisplayAndNoise` | `keywire/tests/roster_limits.rs::owner_display_record_survives_grant_update_that_changes_noise` |
| `go/internal/roster/merge_test.go` | `TestRevokeBeforeMember` | `keywire/tests/roster_limits.rs::earlier_revocation_remains_when_member_arrives_later` |
| `go/internal/roster/merge_test.go` | `TestOwnerNoiseRevoke` | `keywire/tests/roster_limits.rs::revoked_owner_noise_stays_revoked_without_removing_signing_authority` |
| `go/internal/roster/merge_test.go` | `TestRemovedOwnerPreservesDescendantStanding` | `keywire/tests/roster_limits.rs::removed_owner_retains_descendant_adds_but_drops_member_and_node_records` |
| `go/internal/roster/names_test.go` | `TestNameVectors` | `keywire/tests/roster_frames.rs::name_vectors` |
| `go/internal/roster/network_test.go` | `TestNetworkNameCompetingOwners` | `keywire/tests/roster_limits.rs::competing_network_names_order_by_sequence_then_signer_and_drop_removed_owner` |
| `go/internal/roster/remove_test.go` | `TestRemovalGrants` | `keywire/tests/roster_limits.rs::removal_planning_preserves_descendants_and_members_without_restoring_revoked_devices` |
| `go/internal/roster/remove_test.go` | `TestRemovalRefusals` | `keywire/tests/roster_limits.rs::owner_removal_refusals_cover_self_genesis_unknown_and_dependency` |
| `go/internal/roster/remove_test.go` | `TestRemovalAlternateChain` | `keywire/tests/roster_limits.rs::alternate_owner_chain_allows_removal_without_regrant` |
| `go/internal/roster/restore_test.go` | `TestRestoreWholeRoster` | `keywire/tests/roster_limits.rs::retained_record_limit_and_reverse_restore`, `keywire/tests/roster_limits.rs::restore_validates_limits_and_drops_old_members` |
| `go/internal/roster/restore_test.go` | `TestRestoreDropsExpiredAndRefusesInvalid` | `keywire/tests/roster_limits.rs::restore_validates_limits_and_drops_old_members` |
| `go/internal/roster/restore_test.go` | `TestApplyCopyIsIndependent` | `keywire/tests/roster_limits.rs::cloned_roster_merges_do_not_modify_the_original` |
| `go/internal/roster/retain_test.go` | `TestRetentionPerSubjectAndSigner` | `keywire/tests/roster_limits.rs::retention_selects_latest_per_signer_and_lowest_removal_and_revocation_id` |
| `go/internal/roster/retain_test.go` | `TestMemberRetentionBoundary` | `keywire/tests/roster_limits.rs::member_grace_and_retention_boundaries` |
| `go/internal/roster/retain_test.go` | `TestUnreferencedRevokeRetentionBoundary` | `keywire/tests/roster_limits.rs::revocation_retention_boundary_and_subject` |
| `go/internal/roster/retain_test.go` | `TestOldRevokeRetainedBySubject` | `keywire/tests/roster_limits.rs::old_revoke_is_retained_when_new_membership_mentions_subject` |
| `go/internal/roster/retain_test.go` | `TestSupersededOwnerNoiseDoesNotRetainOldRevoke` | `keywire/tests/roster_limits.rs::superseded_owner_key_does_not_keep_old_revocation` |
| `go/internal/roster/retain_test.go` | `TestRemovedOwnerRetainsOwnerAdds` | `keywire/tests/roster_limits.rs::removed_owner_retains_descendant_adds_but_drops_member_and_node_records` |
| `go/internal/roster/revocations_test.go` | `TestRevocationsOrder` | `keywire/tests/roster_limits.rs::revocation_export_orders_owner_ancestry_removals_and_revokes` |
| `go/internal/roster/revocations_test.go` | `TestApplyRevocationsKinds` | `keywire/tests/roster_limits.rs::revocation_only_roster_rejects_other_kinds` |
| `go/internal/roster/scan_test.go` | `FuzzScan` | `keywire/tests/roster_scan_fuzz.rs::roster_scan_go_fuzz_seeds_are_canonical_or_refused` (seeds) |
| `go/internal/roster/scan_test.go` | `TestSign` | `keywire/tests/roster_scan_fuzz.rs::roster_scan_go_fuzz_seeds_are_canonical_or_refused`, `keywire/tests/roster_envelopes.rs::signing_checks_payloads_and_binds_domain_and_network` (invalid UTF-8, unknown fields and absent private keys are not representable by the typed Rust signing API) |
| `go/internal/roster/statement_test.go` | `TestStatementVectors` | `keywire/tests/statement_vectors.rs::signed_vectors`, `keywire/tests/statement_vectors.rs::read_vectors`, `keywire/tests/statement_vectors.rs::roster_and_proof_vectors` |
| `go/internal/roster/statement_test.go` | `TestStatementCases` | `keywire/tests/statement_vectors.rs::statement_vectors_cover_each_refusal_code`, `keywire/tests/statement_vectors.rs::read_vectors`, `keywire/tests/statement_vectors.rs::roster_and_proof_vectors` |
| `go/internal/roster/statement_test.go` | `TestSignStatementBounds` | `keywire/tests/statement_vectors.rs::statement_signing_and_encoding_bounds` |
| `go/internal/roster/statement_test.go` | `TestStatementBytesBounds` | `keywire/tests/statement_vectors.rs::statement_signing_and_encoding_bounds`, `keywire/tests/statement_allocations.rs::oversized_statement_bytes_and_id_are_refused_without_allocation` |
| `go/internal/roster/vectors_test.go` | `TestVectors` | `keywire/tests/roster_frames.rs::network_id_vectors`, `keywire/tests/roster_envelopes.rs::envelopes`, `keywire/tests/roster_envelopes.rs::envelope_state_vectors`, `keywire/tests/roster_merge.rs::merge_vectors`, `keywire/tests/roster_merge.rs::credentials_vectors` |
| `go/internal/roster/verify_test.go` | `TestSmallOrderPoints` | `keywire/tests/roster_envelopes.rs::small_order_signing_keys_are_refused_for_both_sign_bits` |
| `go/internal/roster/verify_test.go` | `TestSigningKeyCanonical` | `keywire/tests/identity_vectors.rs::signing_key_refusals`, `keywire/tests/identity_vectors.rs::domain_app_and_keys` |
| `go/internal/urls/fuzz_test.go` | `FuzzURL` | `keywire/tests/urls_vectors.rs::shared_urls` (seeds) |
| `go/internal/urls/urls_test.go` | `TestVectors` | `keywire/tests/urls_vectors.rs::shared_urls` |
| `go/internal/urls/urls_test.go` | `TestHostPort` | `keywire/tests/urls_vectors.rs::host_ports` |
| `go/invites_test.go` | `TestEveryOpenInviteIsTakenAndReportedByID` | `keywire/tests/pair_connection_exchange.rs::each_open_invite_matches_its_identifier` |
| `go/invites_test.go` | `TestWrongSecretClosesWithoutReply` | `keywire/tests/pair_connection_exchange.rs::each_open_invite_matches_its_identifier` |
| `go/invites_test.go` | `TestNoOpenInviteSendsNothing` | `keywire/tests/pair_connection_exchange.rs::invalid_invite_lists_send_no_second_message` |
| `go/invites_test.go` | `TestOpenInvitesRefusesBadLists` | `keywire/tests/pair_connection_exchange.rs::invalid_invite_lists_send_no_second_message` |
| `go/invites_test.go` | `TestInviteListReadOncePerHandshake` | `keywire/tests/pair_connection_exchange.rs::network_dispatch_pairing_tracks_the_connection` |
| `go/invites_test.go` | `TestInviteTrialsMatchTheOneSecretHandshake` | `keywire/tests/pairing_vectors.rs::{invite_vectors_and_replay,snapshot_padding_and_concurrent_trials}` |
| `go/invites_test.go` | `TestInviteVectors` | `keywire/tests/pairing_vectors.rs::invite_vectors_and_replay` |
| `go/invites_test.go` | `TestOpenInvitesThroughARelay` | `keywire/tests/relay_network.rs::automatic_invite_and_knock_pairing_attach_new_peers` |
| `go/main_test.go` | `TestMain` | n/a: Go test-suite setup isolates a host-secret path; it is not a behavioral test |
| `go/network_accept_test.go` | `TestStreamsArriveOverEveryConnection` | `keywire/tests/network_direct.rs::streams_from_different_peers_are_accepted_in_turn` |
| `go/network_accept_test.go` | `TestAcceptStreamTakesPeersInTurn` | `keywire/src/network/mod.rs::inbox_tests::peers_take_turns_and_both_limits_are_enforced`, `keywire/tests/network_direct.rs::streams_from_different_peers_are_accepted_in_turn` |
| `go/network_latency_test.go` | `TestOwnersKeepTheBestConnection` | `keywire/tests/network_direct.rs::forwarded_streams_are_authenticated_and_ranked_by_path_class` |
| `go/network_latency_test.go` | `TestRelayStatusReportsSessionRTT` | `keywire/tests/network_relay_rounds.rs::{automatic_owner_dial_tries_the_next_advertised_relay,on_demand_owner_dial_races_all_advertised_relays}` |
| `go/network_latency_test.go` | `TestDeviceConnectionsAreNotRedundantPaths` | `keywire/tests/network_direct.rs::connections_from_independent_devices_with_one_key_are_retained` |
| `go/network_latency_test.go` | `TestBetterConnectionWaitsWhileTooMuchIsGoingAway` | `keywire/tests/network_direct.rs::forwarded_streams_are_authenticated_and_ranked_by_path_class` |
| `go/network_node_test.go` | `TestNetworkConnExistingDirect` | `keywire/tests/network_direct.rs::{probes_older_connections_before_retiring_lower_hash,node_dialed_by_endpoint_preserves_both_owner_identities_and_echoes}` |
| `go/network_node_test.go` | `TestNetworkConnDialsEndpoints` | `keywire/tests/network_direct.rs::node_dialed_by_endpoint_preserves_both_owner_identities_and_echoes` |
| `go/network_node_test.go` | `TestNetworkConnForwardsAndPrefersDirect` | `keywire/tests/network_direct.rs::{node_uses_forwarded_connection_then_direct_then_forwarded_again,forwarded_streams_are_authenticated_and_ranked_by_path_class}` |
| `go/network_node_test.go` | `TestNetworkConnErrors` | `keywire/tests/network_direct.rs::{node_resolves_owner_and_reuses_existing_connection,node_races_direct_endpoints_and_reports_conflict,node_conflict_uses_the_last_matching_owner_before_self_check,node_without_paths_is_unreachable}` |
| `go/network_node_test.go` | `TestNetworkConnUnreachableWrapsLastError` | `keywire/tests/network_direct.rs::owner_forward_requests_report_status_reset_and_connect_automatically` |
| `go/network_node_test.go` | `TestNetworkConnCancelledContext` | n/a: Rust futures have no context argument; cancellation drops the future before polling |
| `go/network_node_test.go` | `TestNetworkConnCancelsDial` | `keywire/tests/network_direct.rs::cancelling_a_waiter_does_not_cancel_shared_dial` |
| `go/network_probe_test.go` | `TestNetworkChangedProbesConnectionsAndRelays` | `keywire/tests/network_direct.rs::{network_change_probes_and_closes_silent_connections,network_change_probes_registered_relay_carriers}` |
| `go/network_probe_test.go` | `TestNewConnectionProbesDeadOlderConnection` | `keywire/tests/network_direct.rs::probes_older_connections_before_retiring_lower_hash` |
| `go/network_race_test.go` | `TestRacePrefersDirectPaths` | `keywire/src/network/race.rs::head_start_fallback_and_timeouts` |
| `go/network_race_test.go` | `TestRaceTurnsToRelaysAfterTheHeadStart` | `keywire/src/network/race.rs::head_start_fallback_and_timeouts` |
| `go/network_race_test.go` | `TestRaceTurnsToRelaysAsSoonAsDirectPathsFail` | `keywire/src/network/race.rs::head_start_fallback_and_timeouts` |
| `go/network_race_test.go` | `TestRaceBoundsEveryAttemptAndReportsFailure` | `keywire/src/network/race.rs::head_start_fallback_and_timeouts` |
| `go/network_race_test.go` | `TestRaceLeavesWinnersAfterTheFirst` | `keywire/src/network/race.rs::late_attempt_is_allowed_to_finish_after_winner` |
| `go/network_roster_test.go` | `TestDialSendsRosterCredentials` | `keywire/tests/network_direct.rs::direct_dial_sends_and_persists_the_full_credential_chain` |
| `go/network_test.go` | `TestDialAcceptEcho` | `keywire/tests/network_direct.rs::{unknown_dialed_peer_stays_connected_until_revoked,owner_forwards_between_members_and_revocation_resets_the_pipe}` |
| `go/network_test.go` | `TestHandshakeRejections` | `keywire/tests/connection_ik.rs::{rejects_unknown_peer_without_reply,rejects_other_network_application_and_responder_key,rejects_unknown_wire_version_without_a_reply}` |
| `go/network_test.go` | `TestPendingHandshakeLimit` | `keywire/tests/network_direct.rs::pending_handshakes_are_bounded` |
| `go/network_test.go` | `TestHandshakeTimeout` | `keywire/tests/network_direct.rs::silent_websocket_handshake_times_out` |
| `go/network_test.go` | `TestCloseEndsConnections` | `keywire/tests/network_direct.rs::closing_network_ends_both_sides_of_established_connection` |
| `go/network_test.go` | `TestBaseContextCancellationEndsConnections` | `keywire/tests/network_direct.rs::incoming_path_shutdown_closes_established_connections` (the host supplies a shutdown future per path) |
| `go/network_test.go` | `TestLimitsNormalize` | `keywire/tests/connection_limits.rs::{defaults_and_zero_values,largest_windows_and_valid_custom_limits_are_preserved,refuses_invalid_windows_and_timers}` (negative limits cannot be represented) |
| `go/network_watch_test.go` | `TestSilentPathToANodeIsLeftWithinSeconds` | `keywire/tests/network_direct.rs::passive_network_selects_silent_owner_paths_without_periodic_notifications` |
| `go/pair_approval_test.go` | `TestApprovalTermsMakeTheMemberRecord` | `keywire/tests/pair_connection_exchange.rs::approval_terms_are_preserved_in_member_records` |
| `go/pair_approval_test.go` | `TestApprovalRefusals` | `keywire/tests/pair_connection_exchange.rs::refuses_wrong_invite_remote_and_approval` |
| `go/pair_approval_test.go` | `TestPairingPatternsBeyondInviteAndKnockAreRefused` | `keywire/tests/pair_connection_exchange.rs::pairing_refuses_other_handshake_patterns_before_approval` |
| `go/pair_code_test.go` | `TestPairingCodeVectors` | `keywire/tests/pairing_vectors.rs::pairing_codes` |
| `go/pair_code_test.go` | `TestBothSidesOfAPairingShowOneCode` | `keywire/tests/pair_connection_exchange.rs::invite_and_knock_pairing` |
| `go/pair_code_test.go` | `TestAPairingNotAnsweredInTimeFails` | `keywire/tests/pair_connection_exchange.rs::approval_returned_after_the_deadline_does_not_grant` |
| `go/pair_code_test.go` | `TestADeniedPairingFails` | `keywire/tests/pair_connection_exchange.rs::refuses_wrong_invite_remote_and_approval` |
| `go/pair_knock_test.go` | `TestKnockPairsWhereKnocksAreTaken` | `keywire/tests/pair_connection_exchange.rs::{knocks_can_be_enabled_only_on_a_designated_endpoint,invite_and_knock_pairing}` |
| `go/pair_knock_test.go` | `TestKnockRefusals` | `keywire/tests/pair_connection_exchange.rs::{knocks_can_be_enabled_only_on_a_designated_endpoint,refuses_wrong_invite_remote_and_approval}` |
| `go/pair_knock_test.go` | `TestDataReachesApprove` | `keywire/tests/pair_connection_exchange.rs::invite_and_knock_pairing` |
| `go/pair_knock_test.go` | `TestPairDataIsBounded` | `keywire/tests/pair_connection_exchange.rs::request_data_limit_is_the_same_for_members_and_owners` |
| `go/pair_request_test.go` | `TestPairRequestValidationBeforeApproval` | `keywire/tests/pair_connection_exchange.rs::malformed_requests_and_unproven_signing_keys_never_reach_approval` |
| `go/pair_request_test.go` | `TestEmptyPairRequestRefusedBeforeApproval` | `keywire/tests/pair_connection_exchange.rs::malformed_requests_and_unproven_signing_keys_never_reach_approval` |
| `go/pair_request_test.go` | `TestPairReturnsCredentials` | `keywire/tests/pair_connection_exchange.rs::invite_and_knock_pairing` |
| `go/pair_request_test.go` | `TestPairedMetaIsBoundToItsPairing` | `keywire/tests/pair_connection_exchange.rs::each_approval_metadata_stays_with_its_own_device` |
| `go/pair_request_test.go` | `TestRevokedKeyCannotPairAgain` | `keywire/tests/pair_connection_exchange.rs::refuses_wrong_invite_remote_and_approval` |
| `go/pair_request_test.go` | `TestPairGrantFailureHasNoAck` | `keywire/tests/pair_connection_exchange.rs::failed_roster_save_does_not_acknowledge_pairing` |
| `go/pair_request_test.go` | `TestGoPairRequiresExplicitRequest` | `keywire/tests/pairing_vectors.rs::request_validation_and_proofs` |
| `go/pair_request_test.go` | `TestPairApprovalAfterCancellationHasNoGrant` | `keywire/tests/pair_connection_exchange.rs::approval_returned_after_the_deadline_does_not_grant` |
| `go/pair_signing_test.go` | `TestPairGrantsStatedSigningKey` | `keywire/tests/pair_connection_exchange.rs::each_open_invite_matches_its_identifier` |
| `go/pair_signing_test.go` | `TestPairWithoutSigningKeyGrantsPlainRecord` | `keywire/tests/pair_connection_exchange.rs::each_open_invite_matches_its_identifier` |
| `go/pair_signing_test.go` | `TestPairRefusesUnprovenSigningKey` | `keywire/tests/pair_connection_exchange.rs::malformed_requests_and_unproven_signing_keys_never_reach_approval` |
| `go/pair_signing_test.go` | `TestPairCredentialsCarryStatedKey` | `keywire/tests/pair_connection_credentials.rs::member_credentials_must_carry_exactly_the_stated_signing_key` |
| `go/pair_signing_test.go` | `TestPairRelayGrantsStatedSigningKey` | `keywire/tests/relay_network.rs::automatic_invite_and_knock_pairing_attach_new_peers` |
| `go/pair_signing_test.go` | `TestPairRefusesKeyItDoesNotHold` | `keywire/tests/network_direct.rs::pair_rejects_unheld_signing_key_before_dialing` |
| `go/pair_test.go` | `TestPairThenDial` | `keywire/tests/pair_connection_exchange.rs::{network_dispatch_pairing_tracks_the_connection,approval_can_spend_an_invite_once_during_concurrent_pairings}` |
| `go/pair_test.go` | `TestPairRejections` | `keywire/tests/pair_connection_exchange.rs::{refuses_wrong_invite_remote_and_approval,invalid_invite_lists_send_no_second_message}` |
| `go/pair_wait_test.go` | `TestPairingWaitEndsWhenDialerLeaves` | `keywire/tests/pair_connection_exchange.rs::leaving_during_approval_cancels_the_wait_without_granting` |
| `go/pair_wait_test.go` | `TestPairingWaitEndsWhenKeepalivesStop` | `keywire/tests/pair_connection_wait.rs::stopping_keepalives_ends_a_pending_wait` |
| `go/pair_wait_test.go` | `TestPairingAllowedAfterLongWait` | `keywire/tests/pair_connection_exchange.rs::network_dispatch_pairing_tracks_the_connection` |
| `go/peer_test.go` | `TestOpenStreamDialsOnceForEveryCaller` | `keywire/tests/network_direct.rs::simultaneous_stream_opens_share_one_direct_dial` |
| `go/peer_test.go` | `TestOpenStreamToAMemberNeedsANodeHoldingIt` | `keywire/tests/network_direct.rs::owner_cannot_open_stream_to_an_offline_member_or_self` |
| `go/peer_test.go` | `TestWatchFollowsPeers` | `keywire/tests/network_direct.rs::peer_watch_reports_connection_and_disconnection` |
| `go/peer_test.go` | `TestInboxDropsTheStreamsOfAClosedConnection` | `keywire/src/network/mod.rs::inbox_tests::removing_one_connection_keeps_other_queued_streams` |
| `go/peer_test.go` | `TestConnectionsToOneKeyAreBounded` | `keywire/tests/network_direct.rs::peer_connection_limit_closes_the_oldest_before_ranking` |
| `go/peers_memory_test.go` | `TestPeerDialerConnectsForwardsAndRedialsInMemory` | `keywire/tests/peer_parity.rs::automatic_owner_peers_sync_forward_both_ways_and_redial` (real loopback endpoint plus in-memory forwarded paths) |
| `go/peers_relays_test.go` | `TestIndirectRoundsTakeRelaysInTurn` | `keywire/tests/network_relay_rounds.rs::automatic_owner_dial_tries_the_next_advertised_relay` |
| `go/peers_schedule_test.go` | `TestPeerDialerSchedulesRoundsAndCancels` | `keywire/tests/peer_scheduler_go.rs::{backoff_and_jitter,selection_reset_and_round_order}`, `keywire/tests/network_direct.rs::{automatic_round_dials_every_endpoint_before_either_answers,roster_change_resets_the_automatic_dial_backoff,closing_network_cancels_stalled_automatic_dial}` |
| `go/peers_test.go` | `TestPeerDialerForwardingSyncAndRedial` | `keywire/tests/peer_parity.rs::automatic_owner_peers_sync_forward_both_ways_and_redial` |
| `go/peers_test.go` | `TestDirectNodeKeepsOneConnection` | `keywire/tests/network_direct.rs::node_dialed_by_endpoint_preserves_both_owner_identities_and_echoes` |
| `go/peers_test.go` | `TestPeerDialerCloseCancelsAttempt` | `keywire/tests/network_direct.rs::closing_network_cancels_stalled_automatic_dial` |
| `go/peers_test.go` | `TestPeerDialerUnlessPassive` | `keywire/tests/network_direct.rs::{passive_network_dials_only_on_explicit_stream_open,roster_change_triggers_automatic_owner_dial}` |
| `go/relay_admission_test.go` | `TestRelayRejectsUnadmittedAndExpired` | `keywire/tests/relay_server.rs::invalid_device_credentials_close_the_relay_without_a_reply` |
| `go/relay_admission_test.go` | `TestRelayAllowListAndPattern` | `keywire/tests/relay_server.rs::relay_refuses_wrong_network_version_pattern_and_short_header`, `keywire/tests/relay_http.rs::http_health_and_network_admission` |
| `go/relay_admission_test.go` | `TestRelaySessionLimits` | `keywire/tests/relay_server.rs::session_limits_close_excess_handshakes_after_the_reply` |
| `go/relay_application_test.go` | `TestRelayRefusesApplicationStreams` | `keywire/tests/relay_client.rs::relay_client_refuses_incoming_forward_requests` |
| `go/relay_client_test.go` | `TestRelayClientSettingsCacheAndIdle` | `keywire/tests/relay_manager.rs::{configured_sessions_are_reused_and_replaced_with_settings,idle_on_demand_sessions_are_reused_then_closed}` |
| `go/relay_client_test.go` | `TestRelayClientBackoffAndCancellation` | `keywire/tests/relay_manager.rs::failed_attempts_retry_and_invalid_reconfiguration_is_atomic` |
| `go/relay_client_test.go` | `TestRelayClientCancelsUnsharedAttempt` | `keywire/tests/relay_manager.rs::concurrent_on_demand_acquisitions_share_and_cancel_attempt` |
| `go/relay_conn_test.go` | `TestConnUsesRelayAfterDirectAndForwardersFail` | `keywire/tests/network_relay_rounds.rs::on_demand_owner_dial_races_all_advertised_relays`, `keywire/src/network/race.rs::tests::head_start_fallback_and_timeouts` |
| `go/relay_conn_test.go` | `TestConnDirectSuccessSkipsRelay` | `keywire/tests/network_relay_rounds.rs::direct_owner_dial_succeeds_without_opening_a_relay` |
| `go/relay_knock_test.go` | `TestRelayKnock` | `keywire/tests/relay_server.rs::relay_pairing_and_knock_complete_end_to_end_handshakes` (the responder is explicitly relay-specific) |
| `go/relay_knock_test.go` | `TestRelayKnockRefusals` | `keywire/tests/relay_server.rs::relay_pairing_refusals_do_not_grant_membership`, `keywire/tests/relay_incoming.rs::pairing_policy_and_owner_revocation_refuse_streams` |
| `go/relay_limits_test.go` | `TestRelayPendingLimitAndClosed` | `keywire/tests/relay_http.rs::pending_limit_is_applied_before_network_validation` |
| `go/relay_limits_test.go` | `TestRelayInvalidConfig` | `keywire/src/relay/server.rs::tests::normalization_keeps_custom_values_and_refuses_unrepresentable_bounds` (negative counts and durations are unrepresentable in Rust) |
| `go/relay_pair_dial_test.go` | `TestPairRelay` | `keywire/tests/relay_network.rs::automatic_invite_and_knock_pairing_attach_new_peers` |
| `go/relay_pair_dial_test.go` | `TestPairRelayRefusals` | `keywire/tests/relay_network.rs::automatic_invite_and_knock_pairing_attach_new_peers` |
| `go/relay_pair_test.go` | `TestRelayPairsDeviceWithNamedNode` | `keywire/tests/relay_network.rs::automatic_invite_and_knock_pairing_attach_new_peers` (approval is provided through the relay-specific service) |
| `go/relay_pair_test.go` | `TestRelayPairerAdmission` | `keywire/tests/relay_admission.rs::pairing_accepts_only_valid_shape`, `keywire/tests/relay_sessions.rs::pairing_requires_target_and_enforces_limits_and_rate` |
| `go/relay_pair_test.go` | `TestRelayPairerReachesOnlyPairing` | `keywire/tests/relay_server.rs::{pairing_restricts_target_and_one_concurrent_forward,relay_pairing_refusals_do_not_grant_membership}`, `keywire/tests/relay_incoming.rs::cancelling_device_accept_releases_all_delivery_slots` |
| `go/relay_pair_test.go` | `TestRelayPairingRefusedByNode` | `keywire/tests/relay_server.rs::relay_pairing_refusals_do_not_grant_membership` |
| `go/relay_pair_test.go` | `TestRelayPairerLimits` | `keywire/tests/relay_sessions.rs::{pairing_requires_target_and_enforces_limits_and_rate,total_pairing_limit_applies_across_nodes}`, `keywire/tests/relay_server.rs::{pairing_restricts_target_and_one_concurrent_forward,pairing_and_session_lifetimes_are_enforced}` |
| `go/relay_pair_test.go` | `TestNodeLimitsPairingsFromARelay` | `keywire/tests/relay_incoming.rs::cancelling_pair_responder_releases_pending_and_pairing_slots`, `keywire/tests/relay_server.rs::relay_pairing_and_knock_complete_end_to_end_handshakes` |
| `go/relay_replace_test.go` | `TestRelayReplacedNodeBacksOff` | `keywire/tests/relay_http.rs::registration_manager_backs_off_after_replacement` |
| `go/relay_replace_test.go` | `TestRelayNodeReconnectsAfterItsSessionDies` | `keywire/tests/relay_manager.rs::configured_session_reconnects_after_peer_closes` |
| `go/relay_replace_test.go` | `TestRelayRegistrationIsTheNodesCurrentKey` | `keywire/tests/relay_sessions.rs::replacement_is_atomic_and_obeys_owner_rank`, `keywire/tests/relay_server.rs::replacing_same_key_closes_old_session_without_removing_new_registration` |
| `go/relay_service_test.go` | `TestRelayWithoutDiscoveryRefusesService6` | `keywire/tests/relay_server.rs::missing_discovery_service_refuses_owner_streams` |
| `go/relay_service_test.go` | `TestRelayServiceServesOwnerSessionsOnly` | `keywire/tests/relay_server.rs::service_is_owner_only_and_observes_registration_lifecycle` |
| `go/relay_service_test.go` | `TestRelayServiceRefusesGuests` | `keywire/tests/guest_server_runtime.rs::relay_discovery_service_refuses_guest_sessions` |
| `go/relay_service_test.go` | `TestRelayServicesChecked` | n/a: Rust Config owns an Option for service 6 only; invalid service keys and nil map entries are unrepresentable |
| `go/relay_service_test.go` | `TestRelayServesAfterRegistered` | `keywire/tests/relay_server.rs::discovery_stream_waits_for_registration_callback` |
| `go/relay_test.go` | `TestRelayEncryptedEndToEnd` | `keywire/tests/relay_server.rs::forwarded_ik_connects_end_to_end_through_relay` |
| `go/relay_test.go` | `TestRelayNetworkIsolationAndMemberRegistration` | `keywire/tests/relay_server.rs::member_forwards_to_registered_owner_and_relay_carries_bytes`, `keywire/tests/relay_sessions.rs::member_sessions_do_not_register_a_node` |
| `go/relay_test.go` | `TestRelayRegistrationReplaced` | `keywire/tests/relay_server.rs::replacing_same_key_closes_old_session_without_removing_new_registration` |
| `go/relay_test.go` | `TestRelayForwardLimits` | `keywire/tests/relay_server.rs::forward_limits_and_idle_request_timeout_release_slots` |
| `go/relay_test.go` | `TestRelayLifetime` | `keywire/tests/relay_server.rs::pairing_and_session_lifetimes_are_enforced` |
| `go/relay_test.go` | `TestRelayedDeviceForwardedByItsNode` | `keywire/tests/relay_network.rs::automatic_registrations_deliver_and_track_device_connections` |
| `go/relay_test.go` | `TestRelayAnswersNothingToAnotherNetwork` | `keywire/tests/relay_server.rs::relay_refuses_wrong_network_version_pattern_and_short_header`, `keywire/tests/relay_handshake.rs::relay_rejects_network_mismatch` |
| `go/relay_upgrade_test.go` | `TestRelayFallbackAndDirectUpgrade` | `keywire/tests/relay_server.rs::network_tracks_relayed_forward_and_prefers_direct_upgrade` |
| `go/relay_url_test.go` | `TestRelayAdmitsOnlyTheNetworkItsURLNames` | `keywire/tests/relay_http.rs::websocket_upgrade_performs_admission_and_session` |
| `go/relay_url_test.go` | `TestRelayURLNetworkStrict` | `keywire/tests/connection_fuzz.rs::relay_path_fuzz_seeds_bind_the_network` |
| `go/relay_url_test.go` | `TestCheckURLErrorIsBounded` | `keywire/tests/relay_client.rs::dial_url_rejects_invalid_url_and_bounds_the_websocket_upgrade` |
| `go/relay_watch_test.go` | `TestWatchRelaysFollowsRegistrations` | `keywire/tests/relay_watch.rs::{watch_reports_changes_and_service_is_bound_to_current_manager,registration_watch_coalesces_changes_and_reports_latest_state}`, `keywire/tests/relay_http.rs::registration_manager_backs_off_after_replacement` |
| `go/relay_watch_test.go` | `TestWatchRelaysBounded` | `keywire/tests/relay_watch.rs::watch_limits_and_invalid_urls` |
| `go/relay_watch_test.go` | `TestOpenRelayServiceRefusesOtherServices` | `keywire/tests/relay_watch.rs::watch_reports_changes_and_service_is_bound_to_current_manager` |
| `go/role_feed_test.go` | `TestAttachGetsRoleFeed` | `keywire/tests/network_direct.rs::extension_attachment_reports_unadmitted_initial_role`, `keywire/tests/roster_revoke_live.rs::role_feeds_track_admissions_broadcast_and_coalesce` |
| `go/role_feed_test.go` | `TestOwnerAtAttach` | `keywire/tests/network_direct.rs::extension_role_feed_tracks_admission_and_closes` |
| `go/role_feed_test.go` | `TestRoleFeedFollowsRole` | `keywire/tests/roster_revoke_live.rs::role_feeds_track_admissions_broadcast_and_coalesce`, `keywire/src/network/extension.rs::tests::role_generations_and_overflow` |
| `go/role_feed_test.go` | `TestRoleChangeBetweenSnapshotAndWait` | `keywire/src/network/role_feed_tests.rs::update_between_snapshot_and_wait_is_delivered` |
| `go/role_feed_test.go` | `TestFeedClosesWithNetwork` | `keywire/tests/network_direct.rs::extension_role_feed_tracks_admission_and_closes`, `keywire/src/network/role_feed_tests.rs::ended_feed_keeps_its_last_role_and_generation` |
| `go/role_feed_test.go` | `TestRoleFeedCoalesces` | `keywire/src/network/role_feed_tests.rs::role_changes_coalesce_and_preserve_the_since_generations` |
| `go/role_feed_test.go` | `TestGenerationAtBoundEndsFeed` | `keywire/src/network/role_feed_tests.rs::generation_and_roster_counters_end_the_feed_only_past_the_bound` |
| `go/role_feed_test.go` | `TestGoStateReadersConcurrent` | `keywire/src/network/role_feed_tests.rs::concurrent_readers_observe_initialized_generations` |
| `go/role_feed_test.go` | `TestInvalidConfigAttachesNothing` | `keywire/tests/network_direct.rs::invalid_configuration_neither_attaches_extensions_nor_consumes_roster_watchers` (invalid service handlers and negative limits are unrepresentable by the Rust API) |
| `go/role_feed_test.go` | `TestSecondExtensionFailsAfterFirstAttached` | `keywire/tests/network_direct.rs::failed_attachment_ends_previously_created_feeds` |
| `go/role_feed_test.go` | `TestAttachIsLast` | `keywire/tests/network_direct.rs::extension_attaches_after_watcher_and_before_any_automatic_dial` |
| `go/role_feed_test.go` | `TestRosterCountRisesOnEveryChange` | `keywire/tests/roster_revoke_live.rs::role_feed_counts_each_admission_change_and_guest_share_close` |
| `go/role_feed_test.go` | `TestRosterCountUnchangedWithoutAdmissionChange` | `keywire/tests/roster_revoke_live.rs::role_feeds_track_admissions_broadcast_and_coalesce` |
| `go/role_feed_test.go` | `TestRosterCountRisesOnPeerExpiry` | `keywire/tests/roster_revoke_live.rs::role_feed_observes_member_expiry_without_a_connection` |
| `go/role_feed_test.go` | `TestRosterCountAtBoundEndsFeed` | `keywire/src/network/role_feed_tests.rs::generation_and_roster_counters_end_the_feed_only_past_the_bound` |
| `go/role_feed_test.go` | `TestRosterNoGapAtAttach` | `keywire/tests/roster_revoke_live.rs::role_feed_observes_roster_change_during_attachment` |
| `go/roster_network_test.go` | `TestNetworkRenameSupersedesOtherOwner` | `keywire/tests/roster_limits.rs::network_rename_supersedes_other_owner_and_survives_restore` |
| `go/roster_node_test.go` | `TestOwnersGetTheirOwnNodeAndShareOneOnlyInConflict` | `keywire/tests/roster_limits.rs::generated_owner_nodes_are_distinct_and_conflicts_resolve_on_removal` |
| `go/roster_remove_test.go` | `TestRemoveOwnerAtomic` | `keywire/tests/roster_limits.rs::removing_an_owner_publishes_and_saves_the_complete_regrant_once` |
| `go/roster_remove_test.go` | `TestRemoveOwnerFailuresDoNotPublish` | `keywire/tests/roster_operations_live.rs::owner_removal_save_failure_keeps_state_and_watchers_unchanged`, `keywire/tests/roster_operations_live.rs::owner_removal_refuses_unreissuable_member_without_publishing` |
| `go/roster_restore_test.go` | `TestOpenRosterWholeStore` | `keywire/tests/roster_limits.rs::opening_a_large_reversed_store_restores_the_whole_roster` |
| `go/roster_revoke_guarantee_test.go` | `TestRevokeFailsEveryPathAtOnce` | `keywire/tests/roster_revoke_live.rs::revocation_fails_streams_on_all_live_connections` |
| `go/roster_revoke_guarantee_test.go` | `TestRevokeFailsAWriteBlockedOnFlowControl` | `keywire/tests/roster_revoke_live.rs::revocation_interrupts_write_blocked_by_flow_control` |
| `go/roster_revoke_guarantee_test.go` | `TestRevokeEndsExtensionStreams` | `keywire/tests/roster_revoke_live.rs::revocation_fails_extension_handlers_reading_and_writing` |
| `go/roster_revoke_guarantee_test.go` | `TestRevokeFailsForwardsThroughTheNode` | `keywire/tests/roster_revoke_live.rs::revocation_fails_both_linked_forward_legs` |
| `go/roster_revoke_guarantee_test.go` | `TestRevokeFailsAForwardBeingSetUp` | `keywire/tests/roster_revoke_live.rs::revocation_interrupts_forward_during_setup` |
| `go/roster_revoke_guarantee_test.go` | `TestRevokeDuringRegistration` | `keywire/tests/roster_revoke_live.rs::forward_registration_racing_revocation_fails_both_legs` |
| `go/roster_revoke_guarantee_test.go` | `TestRevokeByApply` | `keywire/tests/roster_revoke_live.rs::{revoked_member_streams_are_refused_before_apply_returns,sync_changes_travel_through_a_member_to_another_peer}` |
| `go/roster_revoke_guarantee_test.go` | `TestRevokeShowsTheMemberOfflineAtOnce` | `keywire/tests/roster_revoke_live.rs::revoked_connection_closes_at_deadline_when_peer_stalls` |
| `go/roster_revoke_guarantee_test.go` | `TestRevokeTwiceChangesNothing` | `keywire/tests/roster_revoke_live.rs::{presence_watch_ignores_idle_checks_and_repeated_revocation,revocation_fails_streams_on_all_live_connections,revoked_connection_closes_at_deadline_when_peer_stalls}` |
| `go/roster_revoke_guarantee_test.go` | `TestRevokeEndsADialedPeerNeverAdmitted` | `keywire/tests/network_direct.rs::unknown_dials_are_bounded_and_revocation_closes_unadmitted_peer` |
| `go/roster_revoke_guarantee_test.go` | `TestRevokeWaitsForARevocationAlreadyBegun` | `keywire/src/network/extension_open_tests.rs::roster_revocation_waits_for_an_already_started_revocation` |
| `go/roster_revoke_guarantee_test.go` | `TestRevokeInConnectedTellsNoFurtherExtension` | `keywire/tests/roster_revoke_live.rs::revocation_in_connected_callback_skips_later_extensions` |
| `go/roster_revoke_guarantee_test.go` | `TestRevokeWhileAnExtensionDispatchWaits` | `keywire/tests/roster_revoke_live.rs::revocation_refuses_extension_dispatch_waiting_for_connected_callback` |
| `go/roster_revoke_test.go` | `TestRosterRevokeReachesConnectedMember` | `keywire/tests/roster_revoke_live.rs::revocation_performs_final_sync_before_closing` |
| `go/roster_revoke_test.go` | `TestRosterRevokeGraceRefusesStreamsAndTimesOut` | `keywire/tests/roster_revoke_live.rs::revoked_connection_closes_at_deadline_when_peer_stalls` |
| `go/roster_sync_apply_test.go` | `TestRosterSyncRetriesEarlierChunks` | `keywire/tests/roster_sync_atomic.rs::sync_commits_all_batches_once_and_rolls_back_failed_save`, `persistent_roster_backend_exchanges_several_wire_batches_atomically` |
| `go/roster_sync_apply_test.go` | `TestRosterSyncApplyRetriesOnlyOnce` | `keywire/tests/roster_sync_retry.rs::retries_dependent_chunks_only_once_per_exchange` |
| `go/roster_sync_apply_test.go` | `TestRosterSyncApplySaveFailure` | `keywire/tests/roster_sync_atomic.rs::sync_commits_all_batches_once_and_rolls_back_failed_save` |
| `go/roster_sync_frame_test.go` | `TestRosterSyncOversize` | `keywire/src/roster_sync.rs::exchange_tests::refuses_oversized_header_before_reading_body`, `keywire/tests/roster_sync_exchange.rs::oversized_summary_header_resets_the_service_stream` |
| `go/roster_sync_frame_test.go` | `TestRosterSyncRecordBatches` | `keywire/src/roster_sync.rs::exchange_tests::sends_bounded_batches_matching_the_reference_codec` |
| `go/roster_sync_frame_test.go` | `TestRosterSyncReceiveLimits` | `keywire/src/roster_sync.rs::exchange_tests::{incoming_exchange_refuses_malformed_summaries,accepts_many_batches_and_rejects_cumulative_overflow}` |
| `go/roster_sync_frame_test.go` | `TestRosterSyncRefusesMalformedBatches` | `keywire/src/roster_sync.rs::exchange_tests::refuses_malformed_batches_and_transfer_overflow` |
| `go/roster_sync_frame_test.go` | `TestRosterSyncRefusesMalformedSummaries` | `keywire/src/roster_sync.rs::exchange_tests::incoming_exchange_refuses_malformed_summaries` |
| `go/roster_sync_test.go` | `TestRosterSyncRing` | `keywire/tests/roster_revoke_live.rs::roster_sync_converges_across_a_three_node_ring` |
| `go/roster_sync_test.go` | `TestRosterSyncMemberCouriersRevocation` | `keywire/tests/roster_revoke_live.rs::sync_changes_travel_through_a_member_to_another_peer` |
| `go/roster_sync_test.go` | `TestRosterSyncTimeout` | `keywire/tests/roster_sync_exchange.rs::stalled_incoming_exchange_is_reset` |
| `go/roster_sync_test.go` | `TestRosterSyncConcurrency` | `keywire/tests/roster_sync_exchange.rs::concurrent_sync_service_streams_past_the_limit_are_reset` |
| `go/roster_sync_test.go` | `TestRosterSyncInitiatorSkipsThirdExchange` | `keywire/src/roster_sync.rs::exchange_tests::slot_wait_times_out_and_automatic_exchange_skips_busy_session` |
| `go/roster_sync_test.go` | `TestRosterSyncRevokedStream` | `keywire/tests/roster_revoke_live.rs::revocation_interrupts_an_existing_roster_sync_stream` |
| `go/roster_sync_trigger_test.go` | `TestRosterSyncPeriodicOwners` | `keywire/tests/roster_revoke_live.rs::accepted_connection_syncs_periodically_between_owners` |
| `go/roster_test.go` | `TestRosterGrants` | `keywire/tests/roster_limits.rs::issued_owner_member_and_revocation_control_admission` |
| `go/roster_test.go` | `TestRosterCredentials` | `keywire/tests/roster_limits.rs::issued_owner_member_and_revocation_control_admission`, `keywire/tests/roster_merge.rs::credentials_vectors` |
| `go/roster_test.go` | `TestRosterPersistenceFailure` | `keywire/tests/roster_limits.rs::persistence_failure_never_publishes_or_notifies_and_duplicates_skip_save` |
| `go/roster_test.go` | `TestRosterConcurrentGrantsAndNotifications` | `keywire/tests/roster_limits.rs::{concurrent_grants_assign_distinct_sequences,concurrent_merge_is_serialized_and_notifications_coalesce}` |
| `go/roster_test.go` | `TestRosterExpiryUsesCurrentClock` | `keywire/tests/roster_limits.rs::member_grace_and_retention_boundaries` (caller supplies current time) |
| `go/roster_test.go` | `TestRosterGrantSequenceAfterRetention` | `keywire/tests/roster_limits.rs::discarded_revocations_do_not_reuse_issued_sequences` |
| `go/rtc_loopback_test.go` | `TestRTCLoopbackCandidate` | n/a: WebRTC and its STUN transport are assigned to the RTC agent |
| `go/rtc_portmap_test.go` | `TestPortMapAddsTheRoutersCandidateAndRemovesItWithThePath` | n/a: WebRTC and its STUN transport are assigned to the RTC agent |
| `go/rtc_portmap_test.go` | `TestPortMapLeavesARefusingRouterAloneUntilTheNetworkChanges` | n/a: WebRTC and its STUN transport are assigned to the RTC agent |
| `go/rtc_test.go` | `TestRTCPathReachesTheNode` | n/a: WebRTC and its STUN transport are assigned to the RTC agent |
| `go/rtc_test.go` | `TestRTCPathAdmitsOnlyTheOfferingDevice` | n/a: WebRTC and its STUN transport are assigned to the RTC agent |
| `go/rtc_test.go` | `TestRTCOffersOneAtATimePerConnection` | n/a: WebRTC and its STUN transport are assigned to the RTC agent |
| `go/rtc_test.go` | `TestRTCDialReplacesAForwardedPath` | n/a: WebRTC and its STUN transport are assigned to the RTC agent |
| `go/statement_test.go` | `TestVerifyStatement` | `keywire/tests/statement_vectors.rs::roster_and_proof_vectors`, `keywire/tests/statement_vectors.rs::signed_vectors`, `keywire/tests/statement_vectors.rs::statement_signing_and_encoding_bounds`, `keywire/tests/pair_connection_credentials.rs::member_credentials_must_carry_exactly_the_stated_signing_key` |
| `go/statement_test.go` | `TestVerifyStatementPurposeFirst` | `keywire/tests/statement_vectors.rs::roster_and_proof_vectors` |
| `go/statement_test.go` | `TestStatementInvalidatedByRevokeAndExpiry` | `keywire/tests/statement_vectors.rs::roster_and_proof_vectors`, `keywire/tests/roster_limits.rs::member_grace_and_retention_boundaries` |
| `go/statement_test.go` | `TestStatementConflict` | `keywire/tests/roster_limits.rs::statement_signing_key_conflicts_change_without_affecting_connection_admission` |
| `go/statement_test.go` | `TestMemberGrantCarriesSigningKey` | `keywire/tests/roster_limits.rs::removal_reissues_member_signing_key_and_later_plain_grant_drops_it` |
| `go/statement_test.go` | `TestStatementProof` | `keywire/tests/statement_vectors.rs::roster_and_proof_vectors` |
| `go/statement_test.go` | `TestSignStatementRefusesZeroSigner` | `keywire/tests/statement_vectors.rs::statement_signing_and_encoding_bounds`, `keywire/tests/statement_vectors.rs::read_vectors` (an absent signer is not representable by Rust Signer) |
| `go/stun_client_test.go` | `TestSTUNClientSharesASocketBetweenRelays` | n/a: WebRTC and its STUN transport are assigned to the RTC agent |
| `go/stun_test.go` | `TestSTUNAnswersABindingRequestWithItsSender` | n/a: WebRTC and its STUN transport are assigned to the RTC agent |
| `go/stun_test.go` | `TestGatherDoesNotWaitOutASilentSTUNServer` | n/a: WebRTC and its STUN transport are assigned to the RTC agent |
| `go/subprotocol_test.go` | `TestDialToldIncompatibleVersion` | `keywire/tests/network_direct.rs::direct_dial_reports_incompatible_version` |
| `go/subprotocol_test.go` | `TestIncompatibleCloseMidMessage` | `keywire/tests/path_websocket.rs::incompatible_close_during_fragmented_message_is_distinct` |
| `go/subprotocol_test.go` | `TestOtherKeywireVersionIsRefused` | `keywire/tests/path_websocket.rs::incompatible_selection_uses_first_valid_version_and_refuses_invalid_versions`, `keywire/tests/relay_http.rs::incompatible_websocket_protocol_is_closed_with_4002` |
| `go/sync_runner_test.go` | `TestSyncRunnerFoldsAsks` | `keywire/src/sync_runner.rs::tests::folds_requests_before_start_and_during_run` |
| `go/sync_runner_test.go` | `TestSyncRunnerTicksWhileDue` | `keywire/src/sync_runner.rs::tests::ticks_only_when_due_and_stops` |
| `go/token_test.go` | `TestGuestTokensValid` | `keywire/tests/guest_tokens.rs::valid_invite_and_share_report_kind_and_owner_key` |
| `go/token_test.go` | `TestGuestTokensRefused` | `keywire/tests/guest_tokens.rs::{verifier_refuses_signed_invalid_fields_and_credentials,removed_owner_cannot_authenticate_an_existing_token,token_vectors}` |
| `go/token_test.go` | `TestGuestSignFacade` | `keywire/tests/guest_tokens.rs::token_signing_enforces_lifetime_and_owner_authority` |
| `go/token_test.go` | `TestGuestTokenSignedEncodingRefusals` | `keywire/tests/guest_tokens.rs::{signing_and_canonical_refusals,token_vectors}` |
