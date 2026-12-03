# State runtime gaps

This is a partial audit, not a complete conformance assessment.

- Shared replicas attach to the role feed, load or discard stored rows according to role generations, support local transactions and watches, and exchange bounded anti-entropy batches on connected peers. Tests cover asymmetric limits, large values, declaration intersection, failed initial loads, failed discards, reset-on-role-loss, demotion and rapid repromotion during an initial load, promotion revalidation, and feed or State closure during a load, and unrelated owned updates during a blocked load; summary-before-batch ordering, unordered summary resets, empty intersections, malformed batch resets, preservation of earlier committed batches, and tombstone replacement before purge, and unseen tombstone persistence across reopen are covered; the runner processes debounce and interval events during exchanges, coalesces pending work, and stops with State; its scheduling has paused-clock regression coverage, while remaining failure cases still need a complete Go comparison and test port.
- Guest connections are served when an owned route admits guests; authorization and observers receive the guest role and share metadata, and queries, commands, channels, row and log subscriptions, blob reads and writes, replay, unknown-route refusal, shared-sync refusal, revocation, and reauthorization have an end-to-end guest-handshake test. Network guest names are reconstructed from authenticated credentials. Further guest coverage still needs a complete Go comparison.
- Refusal and subscription observers are implemented for admitted peers, with typed authorization causes retained through active guards. Coverage includes version, access, authorization, reauthorization, row and log refusals, command rejection and replay, and outcome-unknown command timeouts. Admission errors retain their typed local cause and releases; query, command, and channel admission refusals are withheld after peer revocation; query and channel blocked-response deadlines report timeouts, and reauthorization interrupts a blocked channel write. Blob sink callbacks are tested for idle expiry both when they cooperate with cancellation and when they ignore it; neither may commit. Blob uploads are also tested for reauthorization, separate reader and writer slot exhaustion and release, bounded hashing on fully resumed uploads, and changed-source refusal at offset zero. Reauthorization during a blob read is tested between chunks, including source closure. Other deadline-write edge cases still need a complete Go comparison; guest refusal and subscription observers have an end-to-end test.
- Shared extension attachment errors now retain the typed State cause through network construction; the failed-load path has a regression test.
- Live storage and owned subscriptions exist, with the Go collection-count bound enforced before insertion. Drop refusal, transaction ordering, rollback, no-op versions, transaction budgets, capacity release and cursor resets are covered for persistent and live storage; wake registrations are checked for release and shared-name reference counting; snapshots restarted by compaction or an epoch change, publication before notification, and persistent outcomes across live-state reopening are covered; their full Go behavior and the remaining failure paths in `state_test.go`, `subscribe_test.go`, and `drop_test.go` still need an exhaustive audit and tests.
- Command coverage includes duplicate rejection replay, reservation release after failed successful-handler and rejection-recording commits, wall-clock jumps, restored-store outcome epochs, and clock and outcome retention when reopening with a longer age. A local owned command already running when State closes is tested to commit and return its outcome before the store closes; its handler context is cancelled. Non-command requests end on State close, and a shared transaction instead rolls back with Stopped. A cancelled reauthorization is tested to keep subscriptions paused until the check finishes, and a second revision is tested to reject a stale allow result. Request options and authorization guards exist for several routes. Query and channel deadline waits, read timeouts and cancellation for query, command and channel payloads, compressed replies, and admitted command execution during reauthorization have targeted regression coverage; the remaining commit-safe deadline, read-timeout, and reauthorization cases still need a complete Go comparison and port.
- A caller can provide the shared clock to `OwnedState::open_with_clock`; the scheduling and timeout options use `Timeouts` on the server. Their complete Go option and lifecycle behavior still needs verification.
- The additional limits on blocking row/log workers, authorization guards, wake registrations, and declaration/route names bound collections of work or registrations that the Go runtime leaves unbounded. Their particular capacity choices and the extra store-outcome bound still need a complete conformance review.
- State vector tests iterate all cases in the command, blob, frame, envelope, and shared vector files, including refused envelopes and shared entries. A Go-peer test covers query, commands, owned collections, logs, channels, blobs, and shared replication, but the full Go State test port is unfinished. Log tests also cover bounded history rereads, source refusals, paged catch-up, tail-based resume, and epoch replacement. The `deep/` blob route is out of scope.
- `go/state/blobtree.go` does not exist in this checkout; the corresponding implementation is elsewhere in the Go tree.

- Servers without command registrations now provide Info and a bounded outcome coordinator, using the attached owned store when present. Info includes the actual shared frame bound; empty route groups return the Go-compatible refusals, with integration coverage.

- State shutdown rejects new serving work, cancels and resets active requests, and waits for tracked serving callbacks, blob cleanup, the role follower, and sync runners before closing the store. Async callers can use `close_async` to avoid blocking the executor. Query shutdown and commands that are either mid-payload or already committing have regression tests; an already-started command can commit even though its reset stream reports an unknown outcome. As explicitly requested, Rust also waits for active sync runners and their store workers; Go stops the runner without adding it to the State wait group. The other shutdown races and failure paths still need a complete Go comparison and test port.
- Handler context deadlines are tested for queries, commands, and channels, including absent deadlines and the shorter query timeout. `Client::command_with_cancellation` takes a caller-supplied cancellation future and reports an unknown outcome if cancellation interrupts sending or waiting for the answer.
- A peer opener is tested against automatic redial after disconnection and refusal of an undeclared service.
- Commits and log notifications wake row views, and `views_changed` wakes row and log subscriptions. Regression tests cover collection-backed servers and command-and-log servers without collection routes. Declaration validation also tests Go's refusal of a view with no permitted peers.
- Additional Go regression cases cover revocation during paged log history, reauthorization of an in-flight outcome check, replay after a revoked command has committed, indeterminate command commits, late query and channel rejections after their deadlines, and invalid first or post-subscription frames and short row cursor epochs.
- Blob timer tests cover idle renewal, idle expiry, and the overall attempt cap at Go's exact deadline boundary. Blob integration coverage includes the maximum variant length and refusal of an oversized variant by both client and server.
- A command whose indeterminate commit stops State now retains its own stream long enough to report the unknown outcome, while other serving work is stopped and an explicit close can still interrupt the reply. Regressions cover another active query ending and explicit close while reauthorization holds the reply.
- Shared batch merge chooses the peer's role and samples the shared clock inside the store transaction, after waiting for the State update lock. Tests cover demotion while waiting at either boundary, member-only filtering, removal and promotion before the transaction starts, a clock advance while the store is blocked, and a policy callback changing the role after the transaction's decision.
- Shared sync store updates run on blocking workers, so the sync timeout can reset the exchange even if a store is stalled. Peer disconnection also cancels inbound store work. Cancellation is checked before the store callback starts; inbound workers remain tracked during shutdown. A global worker cap of 16 times `syncs_per_conn` bounds store tasks that ignore cancellation, a bound Go does not provide. Tests cover a stalled merge, peer disconnect, and slot retention after cancellation.
- Lapsed tombstone purges use open replicas independently of the peer role, like Go, and remove entries from the replica currently open after the store commit. A regression covers expired entries and unknown collection names.
- The replica test `loss_and_regain_discards_old_rows_and_refuses_commit` also exercises the coalesced owner-to-member-to-owner transition covered by Go's `TestRoleChangeBetweenSnapshotAndWait`: the old row is discarded from both the replica and store before the new owner generation serves it.
- Go's `TestOwnerMadeMemberKeepsAdmitted` is covered by a demotion regression that checks persistence and writes for admitted collections, and refusal and discard for owner-only collections.
- Go's `TestInFlightMergeDoesNotRepublish` is covered with a store that exposes its previous committed snapshot while a merge is held before commit. Role-loss discard selects rows under the State update lock, so it also discards a row committed by that merge and the row cannot reappear after promotion. Role refresh runs on a blocking worker so waiting for that lock does not stall a single-threaded async executor.
- Go's version-cap discard case is covered in two parts: the memory-store test checks that discard at the maximum head returns `Full`, and `failed_role_discard_stops_state_and_keeps_store_rows` checks that a discard failure stops State without losing its stored rows.
- Go's `TestDiscardAtHeadResetsReader`, `TestBatchBeforeSummaryRefused`, and `TestRoleLossMidExchange` have regressions covering an old cursor after role loss and reopening, an opener resetting a responder that sends a batch before the summary, and an actual two-owner exchange reset after the serving owner loses its role, with the earlier batch discarded.
- Go's `TestOwnersSyncEveryInterval` is covered by a two-owner replication test that delays push notifications, and by a paused-clock scheduler test checking the initial run and subsequent unchanged intervals.
- The local subscription tests cover snapshot and resume, compaction and epoch resets, slow-reader coalescing, close waking a pending read, drop waking a watcher, and reset restart during a multi-page snapshot. The owned-state tests cover live storage routing and rollback, failed persistent commits, persistent outcomes after live rows are lost on reopen, publication before notification, staged input copying and byte limits, and collection capacity after prefix drops. These cases overlap `subscribe_test.go`, `state_test.go`, and `drop_test.go`; they are not yet a test-by-test port of those files.
- Go's default payload read timeout case is covered for queries, commands, and channels, alongside explicit overrides. Each route completes a slow payload after the minimum override but before the configured default, and an incomplete payload times out with a reset and exactly-once admission release.
- The request kinds in Go's allow-during-reauthorization table have held-check coverage: queries, commands, command outcomes, historical log reads, and blob reads and writes complete after an allow. Log and blob requests cannot complete while a check is pending, and uploads cannot commit; denial cases verify the corresponding refusals and cleanup. The broader request and lifecycle audit remains incomplete.
- Admission coverage includes authorization and payload-cap checks before admission, declared-length callbacks, rejection and private causes, release after handlers or handler panics, incomplete payloads, revocation, deadlines, and concurrent query quotas. The complete `admit_test.go` case-by-case comparison remains open.

- Go authorization regression cases for a stream opened during a pending revision, for coalescing repeated triggers, and for waiting until all subscriptions pass or close now have end-to-end subscription tests; the new stream remains paused until its own check passes, and repeated triggers do not produce an unbounded number of checks. All `authorize_test.go` cases have individual inventory mappings.

- Further Go authorization regressions cover a flow-controlled subscription during allow and refusal, a channel send held until allow or refusal, live peer promotion as observed by query authorization and handlers, roster admission changes rechecking subscriptions, and mixed concurrent queries and commands whose bounded authorization callbacks read persistent State. A cancelled authorization caller signals its callback while the callback retains its running slot; cancelling a queued caller releases only its queue slot.

- A channel send cancelled by authorization before it starts writing returns Forbidden without resetting the stream first; the server can then deliver its forbidden response. The allow/refuse regression exercises this path.

- Query handlers can return typed internal failures through the fallible registration methods, including admission and context variants. The observer receives the original local cause while peers receive only the generic internal failure.

## Conformance checklist

- [ ] Go limits and additional Rust bounds reviewed case by case.
- [ ] Refusals, authorization, admission, and peer-controlled decoding reviewed case by case.
- [ ] Close ordering and cancellation reviewed across all handlers, workers, and sync runners.
- [ ] Deadlines, read timeouts, and commit-safe behavior reviewed case by case.
- [ ] Live and owned collections, subscriptions, logs, blobs, channels, and shared replication reviewed against Go.
- [x] Shared vectors and Go peer interoperability checked across all in-scope routes (`state_vectors` and `state_go_interop`; `deep/` excluded).

## Go test inventory

Each unmapped row requires a verified Rust test or an explained Go-only exclusion.

| Go file | Go test | Rust coverage or disposition |
| --- | --- | --- |
| `go/internal/stateshared/vectors_test.go` | `TestSharedVectors` | `partial: state_vectors::shared_vectors (fixture generation is not checked)` |
| `go/internal/stateshared/vectors_test.go` | `TestDigestsFollowChanges` | `state_go_shared::digests_follow_changes` |
| `go/internal/stateshared/vectors_test.go` | `TestStagedMergesApart` | `state_go_shared::staged_writes_count_and_preserve_first_changed_order` |
| `go/internal/statewire/head_test.go` | `TestHeadReadsTheVectorsAsReadDoes` | `state_edges::head_and_reader_take_envelope_vectors_alike` |
| `go/internal/statewire/head_test.go` | `TestHeadStopsBeforeThePayload` | `state_go_wire::heads_stop_at_each_kind_of_payload` |
| `go/internal/statewire/head_test.go` | `TestHeadAllocatesNothingForThePayload` | `partial: state_go_wire::huge_declared_payload_does_not_read_the_payload (allocation count is not measured)` |
| `go/internal/statewire/head_test.go` | `TestHeadRefusesWhatDecodeRefuses` | `state_go_wire::head_rejects_all_noncanonical_forms_before_payload` |
| `go/internal/statewire/head_test.go` | `TestHeadBoundsAndCuts` | `state_edges::head_stops_before_payload_and_checks_cuts` |
| `go/internal/statewire/statewire_test.go` | `TestEnvelopeVectors` | `partial: state_vectors::envelope_vectors (fixture generation is not checked)` |
| `go/internal/statewire/statewire_test.go` | `TestLengthRefusedBeforeReading` | `state_go_wire::oversized_frame_length_is_refused_before_reading_its_body` |
| `go/internal/statewire/statewire_test.go` | `TestFramesRoundTrip` | `state_go_wire::framing_round_trip_and_refuses_oversized_before_writing` |
| `go/internal/statewire/statewire_test.go` | `TestVarint` | `state_edges::head_checks_name_id_and_body_order_before_payload` |
| `go/state/access_test.go` | `TestNodeMakesOnlyTheRequestsSharedWithNodes` | `state_client::owner_peer_only_accesses_routes_shared_with_nodes` |
| `go/state/access_test.go` | `TestMemberServesNoOwnedRequest` | `state_client::a_member_never_serves_owned_queries_to_a_node` |
| `go/state/access_test.go` | `TestStateLeavesCoreServicesAlone` | `state_client::state_extension_leaves_the_connection_available_for_later_requests` |
| `go/state/access_test.go` | `TestUnknownVersionFails` | `state_client::refusal_observer_reports_version_but_not_invalid_frames` |
| `go/state/access_test.go` | `TestFirstMessageTimeout` | `state_client::incomplete_first_frame_is_reset_at_the_request_timeout` |
| `go/state/access_test.go` | `TestMessageOutOfStateResets` | `state_client::invalid_exchange_state_and_short_row_cursor_reset_streams` |
| `go/state/access_test.go` | `TestInfoTellsTheLimits` | `state_client::info_reports_configured_limits_and_rejects_a_smaller_client_bound` |
| `go/state/access_test.go` | `TestGuestsHaveNoImplicitAccessToAnyPrimitive` | `state_guest::guest_queries_subscriptions_and_reauthorization` |
| `go/state/access_test.go` | `TestSourcesServeEachPeerItsView` | `state_guest::guest_queries_subscriptions_and_reauthorization` |
| `go/state/access_test.go` | `TestViewNeedsPeers` | `state::collections::tests::a_view_requires_peer_access` |
| `go/state/access_test.go` | `TestRegistrationsAreIndependent` | `state_guest::guest_queries_subscriptions_and_reauthorization` |
| `go/state/access_test.go` | `TestGuestAndNodeRegistrationsRefuseOthers` | `state_guest::guest_queries_subscriptions_and_reauthorization; state_client::owner_peer_only_accesses_routes_shared_with_nodes` |
| `go/state/access_test.go` | `TestViewsWokenByCommitsAndViewsChanged` | `state_client::view_and_log_sources_are_rechecked_on_all_relevant_notifications` |
| `go/state/access_test.go` | `TestGuestRefusalObserved` | `state_guest::guest_queries_subscriptions_and_reauthorization` |
| `go/state/access_test.go` | `TestSharedNeverReachesGuests` | `state_guest::guest_queries_subscriptions_and_reauthorization` |
| `go/state/admit_refusal_test.go` | `TestAdmitRejectionAfterRefusalIsForbidden` | `state_client::admission_rejection_after_revocation_never_reaches_peer` |
| `go/state/admit_refusal_test.go` | `TestRefusalInterruptsThePayloadRead` | `state_client::query_reauthorization_interrupts_payload_read_and_releases_admission; state_client::command_and_channel_read_timeouts_release_admission_and_reset` |
| `go/state/admit_test.go` | `TestMaxPayloadCapsEachRoute` | `state_client::payload_caps_apply_before_admission_for_every_request_route` |
| `go/state/admit_test.go` | `TestHandleOptionsAreChecked` | `state_client::payload_read_timeout_registration_checks_each_request_route; state::config::tests::request_options_refuse_out_of_range_values (negative lengths, nil admission, and log/blob request options are unrepresentable)` |
| `go/state/admit_test.go` | `TestPastTheCapReadsAndHoldsNoPayload` | `partial: state_client::payload_caps_apply_before_admission_for_every_request_route (allocation measurement remains)` |
| `go/state/admit_test.go` | `TestAdmitRefusalReadsNoPayload` | `state_client::admission_refuses_all_routes_before_payload_is_read` |
| `go/state/admit_test.go` | `TestAdmitSeesTheDeclaredLength` | `state_client::payload_caps_apply_before_admission_for_every_request_route` |
| `go/state/admit_test.go` | `TestUnauthorizedPeerNeverReachesAdmit` | `state_client::unauthorized_requests_never_reach_admission_or_payload_checks` |
| `go/state/admit_test.go` | `TestAdmitReleasesAfterTheHandler` | `state_client::payload_caps_apply_before_admission_for_every_request_route` |
| `go/state/admit_test.go` | `TestAdmitReleasesAfterAPanic` | `state_client::admission_releases_after_query_and_channel_handler_panics` |
| `go/state/admit_test.go` | `TestAdmitReleasesAPayloadCutShort` | `state_client::cut_payloads_and_lost_connections_release_admission_once` |
| `go/state/admit_test.go` | `TestAdmitReleasesOnlyOnceTheHandlerReturned` | `state_client::admission_release_waits_for_cancelled_handlers_to_return` |
| `go/state/admit_test.go` | `TestAdmitConservesQuotaUnderLoad` | `partial: state_client::admission_quota_remains_bounded_under_concurrent_queries (command and channel remain)` |
| `go/state/admit_test.go` | `TestPastTheCapAnswersWithThePayloadSent` | `state_client::payload_caps_apply_before_admission_for_every_request_route` |
| `go/state/admit_test.go` | `TestCloseResetsACommandMidPayload` | `state_client::closing_state_resets_a_command_with_an_incomplete_payload` |
| `go/state/authorize_test.go` | `TestZeroAccessRefused` | `state::query_server::guest_tests::registration_rejects_zero_invalid_and_local_only_access` |
| `go/state/authorize_test.go` | `TestNoPeersRefusesEveryone` | `state_client::local_only_collection_can_be_watched_but_refuses_remote_members` |
| `go/state/authorize_test.go` | `TestNoPeersAloneOnly` | `state::query_server::guest_tests::registration_rejects_zero_invalid_and_local_only_access; state::config::tests::access_and_service_refusals` |
| `go/state/authorize_test.go` | `TestSharedCollectionAccessMustBeZero` | `state::query_server::guest_tests::registration_rejects_zero_invalid_and_local_only_access` |
| `go/state/authorize_test.go` | `TestGuestsFromAccess` | `state::query_server::guest_tests::extension_advertises_guests_only_for_guest_accessible_routes` |
| `go/state/authorize_test.go` | `TestOnRefusedGetsReason` | `state_client::authorization_reason_is_not_disclosed_to_the_peer` |
| `go/state/authorize_test.go` | `TestAuthorizeAskedForEveryKind` | `state_guest::guest_queries_subscriptions_and_reauthorization; state_client::query_authorizer_and_handler_observe_current_peer_role` |
| `go/state/authorize_test.go` | `TestAuthorizeDeniesBeforeHandler` | `state_client::authorization_refuses_before_command_query_blob_and_subscription_sources` |
| `go/state/authorize_test.go` | `TestAuthorizeErrorAndTimeoutDeny` | `state_client::authorization_error_and_timeout_refuse_and_report_local_causes` |
| `go/state/authorize_test.go` | `TestAuthorizeBounded` | `state_client::concurrent_query_and_command_authorization_is_bounded_and_can_read_state` |
| `go/state/authorize_test.go` | `TestAuthorizeIgnoringCancellation` | `state_client::stalled_authorizers_bound_running_and_queued_peer_requests; state::authorization::tests::timed_out_callback_keeps_slot_and_receives_cancellation` |
| `go/state/authorize_test.go` | `TestAuthorizeQueueFullRefuses` | `state::authorization::tests::queue_and_running_callbacks_are_bounded` |
| `go/state/authorize_test.go` | `TestReplayAskedAgain` | `state_client::command_outcome_pending_and_reauthorization_during_handler` |
| `go/state/authorize_test.go` | `TestRosterChangeRechecksStreams` | `state_client::roster_admission_change_rechecks_existing_subscription` |
| `go/state/authorize_test.go` | `TestReauthorizeEndsRefusedStreams` | `state_client::reauthorization_refuses_only_matching_active_streams` |
| `go/state/authorize_test.go` | `TestUncheckedStreamSendsNothing` | `state_client::cancelled_reauthorization_keeps_subscription_invalidated; state_client::reauthorization_waits_until_each_subscription_is_checked_or_closed` |
| `go/state/authorize_test.go` | `TestReauthorizeReturnsAfterEveryStream` | `state_client::reauthorization_waits_until_each_subscription_is_checked_or_closed` |
| `go/state/authorize_test.go` | `TestReauthorizeCancelledKeepsInvalidation` | `state_client::cancelled_reauthorization_keeps_subscription_invalidated` |
| `go/state/authorize_test.go` | `TestTriggersCoalesce` | `state_client::repeated_reauthorization_coalesces_during_a_slow_check` |
| `go/state/authorize_test.go` | `TestSecondTriggerDuringSlowCheck` | `state_client::newer_reauthorization_discards_an_older_check_result` |
| `go/state/authorize_test.go` | `TestStreamOpenedDuringRound` | `state_client::subscription_opened_during_reauthorization_checks_current_revision` |
| `go/state/authorize_test.go` | `TestRaiseBeforeTakeDrops` | `state_client::owned_view_is_reread_after_authorization_revision` |
| `go/state/authorize_test.go` | `TestDroppedLogBatchResent` | `state_client::log_batch_is_reread_after_a_policy_revision` |
| `go/state/authorize_test.go` | `TestRaisedNotYetDrained` | `state_client::cancelled_reauthorization_keeps_subscription_invalidated; state_client::newer_reauthorization_discards_an_older_check_result (Rust invalidates guards atomically during the raise)` |
| `go/state/authorize_test.go` | `TestWriteBlockedHoldsNoLock` | `state_client::reauthorization_interrupts_a_flow_controlled_subscription` |
| `go/state/authorize_test.go` | `TestChannelSendWaitsForCheck` | `state_client::channel_send_waits_for_reauthorization_and_reports_refusal` |
| `go/state/authorize_test.go` | `TestPeerRoleIsTheCurrentAdmission` | `state_client::query_authorizer_and_handler_observe_current_peer_role` |
| `go/state/authorize_test.go` | `TestLocalDemotionEndsOwnedStreams` | `state::query_server::guest_tests::local_demotion_ends_row_log_and_channel_streams` |
| `go/state/authorize_test.go` | `TestRefusalAnswerBounded` | `state_client::full_channel_window_bounds_the_forbidden_response` |
| `go/state/authorize_test.go` | `TestOpenSubscriptionsReadForTheCurrentRole` | `state_client::open_row_and_log_subscriptions_read_for_the_current_peer_role` |
| `go/state/blobs_test.go` | `TestBlobVectors` | `partial: state_vectors::blob_vectors (fixture generation is not checked)` |
| `go/state/blobs_test.go` | `TestHashBlobRefusesBeforeReading` | `state_edges::blob_refuses_before_read_and_hash_pages_are_bounded` |
| `go/state/blobs_test.go` | `TestReadBlobStreamsVerifiedChunks` | `state_client::blob_server_reads_resumes_writes_and_aborts_invalid_uploads` |
| `go/state/blobs_test.go` | `TestReadBlobVariantReachesTheSource` | `state_client::blob_server_reads_resumes_writes_and_aborts_invalid_uploads` |
| `go/state/blobs_test.go` | `TestReadBlobRefusesWhatIsNotThere` | `state_client::blob_server_reads_resumes_writes_and_aborts_invalid_uploads` |
| `go/state/blobs_test.go` | `TestChunkSizeMismatchRefused` | `state_client::blob_server_reads_resumes_writes_and_aborts_invalid_uploads` |
| `go/state/blobs_test.go` | `TestEmptyBlob` | `state_client::blob_server_reads_resumes_writes_and_aborts_invalid_uploads` |
| `go/state/blobs_test.go` | `TestReadResumesAfterCut` | `state_go_interop::go_state_operations_and_shared_replication; state_client::blob_server_reads_resumes_writes_and_aborts_invalid_uploads` |
| `go/state/blobs_test.go` | `TestReadResumeOfChangedBlobRefused` | `state_client::blob_resume_at_zero_refuses_a_changed_source; state_client::blob_server_reads_resumes_writes_and_aborts_invalid_uploads` |
| `go/state/blobs_test.go` | `TestCorruptChunkRefusedOnRead` | `partial: state_go_interop::go_state_operations_and_shared_replication (observer and preceding chunk counts remain)` |
| `go/state/blobs_test.go` | `TestClientVerifiesTheNode` | `state_client::blob_client_rejects_forged_hashes_corrupt_chunks_and_short_or_crossing_pages` |
| `go/state/blobs_test.go` | `TestHashListOverBoundRefusedBeforeAllocation` | `partial: state_edges::blob_refuses_before_read_and_hash_pages_are_bounded (allocation measurement and complete wire cases remain)` |
| `go/state/blobs_test.go` | `TestWriteBlobKeepsItAndNamesIt` | `state_client::blob_server_reads_resumes_writes_and_aborts_invalid_uploads` |
| `go/state/blobs_test.go` | `TestWriteBlobRefusesWhatDoesNotFit` | `partial: state_client::blob_server_reads_resumes_writes_and_aborts_invalid_uploads (sink and commit refusals remain)` |
| `go/state/blobs_test.go` | `TestCommitOnlyAfterEveryChunk` | `partial: state_client::blob_server_reads_resumes_writes_and_aborts_invalid_uploads (all partial chunk cases remain)` |
| `go/state/blobs_test.go` | `TestDigestMismatchAtCommitRefused` | `partial: state_client::blob_server_reads_resumes_writes_and_aborts_invalid_uploads (post-hash changed bytes remain)` |
| `go/state/blobs_test.go` | `TestWriteResumesAfterCut` | `partial: state_go_interop::go_state_operations_and_shared_replication (recorded offset and sink counters remain)` |
| `go/state/blobs_test.go` | `TestHeldOffBoundaryRefused` | `partial: state_client::blob_server_reads_resumes_writes_and_aborts_invalid_uploads; state_client::fully_resumed_blob_hashes_with_a_small_buffer (all invalid held offsets remain)` |
| `go/state/blobs_test.go` | `TestWriteOfChangedSourceFails` | `state_client::blob_upload_refuses_a_source_changed_after_hashing` |
| `go/state/blobs_test.go` | `TestReadersAndWritersSlotted` | `state_client::blob_reader_and_writer_slots_refuse_concurrent_attempts` |
| `go/state/blobs_test.go` | `TestBlobIdleEndsStalledAttempt` | `partial: state::query_server::blob_routes::tests::expired_idle_cannot_be_renewed; state_client::blob_sink_work_obeys_idle_deadline_before_commit (stalled network read and write remain)` |
| `go/state/blobs_test.go` | `TestBlobTimeoutCapsAttempt` | `partial: state::query_server::blob_routes::tests::completed_chunks_renew_idle_but_never_extend_the_attempt (end-to-end resume remains)` |
| `go/state/blobs_test.go` | `TestResumeIsANewRequest` | `state_client::resumed_blob_upload_is_reauthorized_before_sink_reopens` |
| `go/state/blobs_test.go` | `TestReaderClosedOnEveryPath` | `partial: state_client::blob_server_reads_resumes_writes_and_aborts_invalid_uploads (all failure branches remain)` |
| `go/state/blobs_test.go` | `TestMemoryBoundedOnLargeBlob` | `partial: state_client::fully_resumed_blob_hashes_with_a_small_buffer (allocation measurement remains)` |
| `go/state/blobs_test.go` | `TestOtherVersionToldApart` | `partial: state_client::refusal_observer_reports_version_but_not_invalid_frames (blob-specific responses remain)` |
| `go/state/blobs_test.go` | `TestChunksDoNotOverflow` | `state_edges::blob_refuses_before_read_and_hash_pages_are_bounded` |
| `go/state/blobs_test.go` | `TestReadResumedAtZeroChecksTheDigest` | `state_client::blob_resume_at_zero_refuses_a_changed_source` |
| `go/state/blobs_test.go` | `TestSinkWorkBoundedByBlobIdle` | `state_client::blob_sink_work_obeys_idle_deadline_before_commit` |
| `go/state/channel_test.go` | `TestChannelRoundTrip` | `state_client::channel_server_round_trip_half_close_and_refusal` |
| `go/state/channel_test.go` | `TestChannelPeerGoingAway` | `partial: state_client::channel_server_round_trip_half_close_and_refusal (peer cancellation and send after refusal remain)` |
| `go/state/channel_test.go` | `TestChannelAuth` | `state_client::owner_peer_only_accesses_routes_shared_with_nodes; state_client::channel_server_round_trip_half_close_and_refusal` |
| `go/state/channel_test.go` | `TestChannelCap` | `state_client::channel_server_enforces_per_connection_limit_and_reauthorization` |
| `go/state/commands_test.go` | `TestCommandRunsOnce` | `state_commands::command_replay_conflict_and_atomic_rejection` |
| `go/state/commands_test.go` | `TestCommandIDsAreScopedToPeer` | `state_commands::command_keys_are_scoped_to_peer` |
| `go/state/commands_test.go` | `TestRejectionDiscardsWritesAndIsRecorded` | `state_commands::command_replay_conflict_and_atomic_rejection; state_client::command_server_replays_rejects_and_admits_before_payload` |
| `go/state/commands_test.go` | `TestFailedCommandRunsAgain` | `state_client::command_server_replays_rejects_and_admits_before_payload` |
| `go/state/commands_test.go` | `TestUnknownCommandRejected` | `state_client::command_server_replays_rejects_and_admits_before_payload` |
| `go/state/commands_test.go` | `TestCommandIDMustBe16Bytes` | `state_client::command_deadline_distinguishes_committed_and_uncommitted` |
| `go/state/commands_test.go` | `TestReusedCommandIDConflicts` | `state_commands::command_replay_conflict_and_atomic_rejection; state_client::command_server_replays_rejects_and_admits_before_payload` |
| `go/state/commands_test.go` | `TestCallCarriesKey` | `state_client::command_server_replays_rejects_and_admits_before_payload (the route name is captured by registration)` |
| `go/state/commands_test.go` | `TestBusyRunsNothing` | `state_commands::outcome_capacity_and_reopening_preserve_outcomes` |
| `go/state/commands_test.go` | `TestOutcomesExpireByAge` | `state_commands::expired_outcomes_make_room_and_original_command_runs_again` |
| `go/state/commands_test.go` | `TestDuplicateWaitsForInFlight` | `state_client::duplicate_command_waits_with_one_command_slot` |
| `go/state/commands_test.go` | `TestDuplicateRunsWhenFlightRecordsNothing` | `state_commands::duplicate_waits_and_retries_after_an_unrecorded_failure` |
| `go/state/commands_test.go` | `TestRejectionGapAdmitsNoDuplicate` | `state_commands::concurrent_duplicate_receives_recorded_rejection` |
| `go/state/commands_test.go` | `TestCommandingCapBusy` | `state_client::duplicate_command_waits_with_one_command_slot` |
| `go/state/commands_test.go` | `TestExpiryNotUndoneByRejection` | `state_commands::outcome_expiration_is_not_rolled_back_by_a_rejected_command` |
| `go/state/commands_test.go` | `TestReservationReleasedOnEveryPath` | `state_commands::failed_commits_release_command_outcome_reservations; state_commands::failure_and_invalid_rejection_do_not_record` |
| `go/state/commands_test.go` | `TestReplayChecksAccess` | `state_client::query_authorizer_and_handler_observe_current_peer_role` |
| `go/state/commands_test.go` | `TestUnknownNameForbiddenToGuests` | `state_guest::guest_queries_subscriptions_and_reauthorization` |
| `go/state/commands_test.go` | `TestWallClockStepKeepsOutcomes` | `state_commands::outcome_retention_uses_monotonic_time_not_shared_wall_clock` |
| `go/state/commands_test.go` | `TestOutcomeClockResumesAtOpen` | `state_commands::outcome_clock_resumes_and_longer_retention_keeps_epoch_and_replay` |
| `go/state/commands_test.go` | `TestShorterAgeNewOutcomeEpoch` | `state_commands::expired_outcomes_make_room_and_reopen_with_shorter_retention_clears_them` |
| `go/state/commands_test.go` | `TestRestoredStoreNewOutcomeEpoch` | `state_commands::restored_store_epoch_discards_outcomes_but_keeps_clock_progress` |
| `go/state/commands_test.go` | `TestCancelAfterSendOutcomeUnknown` | `state_client::explicit_command_cancellation_distinguishes_unsent_and_unknown_outcomes; state_client::admission_release_waits_for_cancelled_handlers_to_return` |
| `go/state/commands_test.go` | `TestIndeterminateCommandOutcomeUnknown` | `state_client::an_indeterminate_command_commit_reports_unknown_outcome` |
| `go/state/commands_test.go` | `TestCommandSendHonorsCtx` | `state_client::explicit_command_cancellation_distinguishes_unsent_and_unknown_outcomes` |
| `go/state/compress_test.go` | `TestStateCompression` | `partial: state_client::query_compression_depends_on_declaration_and_negotiated_feature (rows, logs, and blobs remain)` |
| `go/state/compress_test.go` | `TestStateCompressionWithout` | `partial: state_client::query_compression_depends_on_declaration_and_negotiated_feature (rows, logs, and blobs remain)` |
| `go/state/compress_test.go` | `TestStateSyncCompression` | `state_client::shared_sync_compresses_only_declared_collections` |
| `go/state/conformance_test.go` | `TestMemStore` | `state::storetest::tests::memory_conformance` |
| `go/state/conformance_test.go` | `TestLiveStoreConforms` | `partial: state_owned::live_storage_routes_rolls_back_and_starts_fresh; state_owned::drops_obey_transaction_order_budget_and_storage_kind (Go live-as-Store conformance adapter has no Rust equivalent)` |
| `go/state/conformance_test.go` | `TestNativeStoreConforms` | `partial: keywire-sqlite::store::conformance; keywire-sqlite::store::native_conformance (Go native test-store adapter has no Rust equivalent)` |
| `go/state/deadline_test.go` | `TestDeadlineIsChecked` | `state_client::payload_read_timeout_registration_checks_each_request_route; state::config::tests::request_options_refuse_out_of_range_values (negative Duration and log/blob options are unrepresentable)` |
| `go/state/deadline_test.go` | `TestDeadlineBoundsTheWaitForTheGuard` | `partial: state_client::query_deadline_releases_admission_while_reauthorization_waits; state_client::channel_deadline_releases_admission_while_reauthorization_waits; state_client::committed_command_deadline_resets_while_reauthorization_waits` |
| `go/state/deadline_test.go` | `TestNoDeadlineWaitsForTheGuard` | `state_client::requests_without_deadlines_wait_for_held_reauthorization` |
| `go/state/deadline_test.go` | `TestDeadlineBoundsTheWaitForTheKey` | `state_client::duplicate_deadline_resets_when_original_may_commit` |
| `go/state/deadline_test.go` | `TestDeadlineReachesTheHandler` | `state_client::request_deadlines_reach_each_handler_and_query_timeout_takes_precedence` |
| `go/state/deadline_test.go` | `TestDeadlineEndsAQuery` | `state_client::query_deadline_cancels_handler_before_releasing_admission` |
| `go/state/deadline_test.go` | `TestDeadlineEndsACommand` | `state_client::command_deadline_distinguishes_committed_and_uncommitted` |
| `go/state/deadline_test.go` | `TestDeadlineEndsAChannel` | `state_client::channel_deadline_ends_handler_with_timeout` |
| `go/state/deadline_test.go` | `TestDeadlineBoundsThePayloadRead` | `state_client::payload_read_deadline_covers_query_command_and_channel; state_client::query_payload_deadline_releases_admission_during_reauthorization` |
| `go/state/deadline_test.go` | `TestDeadlineReplacesALateRejection` | `state_client::deadlines_replace_late_query_and_channel_rejections` |
| `go/state/deadline_test.go` | `TestDeadlineBoundsAHeldFailure` | `partial: state_client::failed_command_deadline_releases_admission_during_reauthorization; state_client::channel_failure_deadline_releases_admission_during_reauthorization (query and denied authorization remain)` |
| `go/state/deadline_test.go` | `TestDeadlineResetsAHeldFailureOfUnknownOutcome` | `partial: state_client::duplicate_deadline_resets_when_original_may_commit; state_client::committed_command_deadline_resets_while_reauthorization_waits (busy and conflicting failures during a held check remain)` |
| `go/state/deadline_test.go` | `TestDeadlineBoundsABlockedAnswer` | `partial: state_client::compressed_channel_deadline_reports_blocked_write_and_releases_admission; state_client::compressed_query_deadline_drains_before_releasing_admission (blocked command response remains)` |
| `go/state/deadline_test.go` | `TestDeadlineDrainsACompressedReply` | `partial: state_client::compressed_query_deadline_drains_before_releasing_admission; state_client::compressed_channel_deadline_reports_blocked_write_and_releases_admission (small replies and channel burst remain)` |
| `go/state/deadline_test.go` | `TestRefusalEndsAChannelDrain` | `unmapped` |
| `go/state/drop_test.go` | `TestDropReleasesCollections` | `state_owned::dropping_prefix_collections_releases_store_capacity` |
| `go/state/drop_test.go` | `TestDropResetsOldCursors` | `state_owned::dropped_collections_reset_preexisting_cursors_and_wake_watchers` |
| `go/state/drop_test.go` | `TestDropWakesWatchers` | `state_owned::dropped_collections_reset_preexisting_cursors_and_wake_watchers` |
| `go/state/drop_test.go` | `TestDropRefusesShared` | `state_owned::drops_obey_transaction_order_budget_and_storage_kind` |
| `go/state/drop_test.go` | `TestDropOfNothingTakesNoVersion` | `state_owned::drops_obey_transaction_order_budget_and_storage_kind` |
| `go/state/drop_test.go` | `TestDropInTransaction` | `state_owned::drops_obey_transaction_order_budget_and_storage_kind` |
| `go/state/drop_test.go` | `TestDropAtVersionCapFails` | `state::store::tests::version_ceiling_preserves_store; state::owned::live::tests::version_ceiling_preserves_rows_and_allows_absent_drop` |
| `go/state/drop_test.go` | `TestDropCountsTowardTxBudget` | `state_owned::drops_obey_transaction_order_budget_and_storage_kind` |
| `go/state/logs_test.go` | `TestLogTailThenResume` | `state_client::log_server_tail_resume_trim_and_history` |
| `go/state/logs_test.go` | `TestLogSyncedOnlyAtTheHead` | `state_client::log_subscription_marks_only_head_synced_and_applies_tail_to_resume` |
| `go/state/logs_test.go` | `TestLogTailResumedFarBehindStartsOver` | `state_client::log_subscription_marks_only_head_synced_and_applies_tail_to_resume` |
| `go/state/logs_test.go` | `TestLogResetWhenTrimmed` | `state_client::log_server_tail_resume_trim_and_history` |
| `go/state/logs_test.go` | `TestLogResetWhenRewrittenWhileFollowing` | `state_client::log_subscription_resets_when_source_rewrites_its_epoch` |
| `go/state/logs_test.go` | `TestLogOfEmptyNameRejected` | `state_client::log_server_refuses_invalid_requests_and_extra_frames` |
| `go/state/logs_test.go` | `TestLogWithoutSourceNotFound` | `state_client::log_server_refuses_invalid_requests_and_extra_frames` |
| `go/state/logs_test.go` | `TestLogLongestPrefixWins` | `state_client::log_routes_choose_longest_prefix_and_history_handles_mid_read_trim` |
| `go/state/logs_test.go` | `TestReadLogGivesTheEntriesBefore` | `state_client::log_subscription_marks_only_head_synced_and_applies_tail_to_resume` |
| `go/state/logs_test.go` | `TestReadLogAnswersInPagesLatestFirst` | `state_client::log_history_pages_latest_first_and_rejects_bad_sources` |
| `go/state/logs_test.go` | `TestReadLogTrimmedMidReadEndsAtTheStart` | `state_client::log_routes_choose_longest_prefix_and_history_handles_mid_read_trim` |
| `go/state/logs_test.go` | `TestReadLogIsBounded` | `state_client::log_subscription_marks_only_head_synced_and_applies_tail_to_resume` |
| `go/state/logs_test.go` | `TestReadLogOfAnotherEpochIsStale` | `state_client::log_server_tail_resume_trim_and_history` |
| `go/state/logs_test.go` | `TestMemLogsBounded` | `state::logs::tests::bounded_and_atomic` |
| `go/state/logs_test.go` | `TestLogPagesChecked` | `state_client::log_history_pages_latest_first_and_rejects_bad_sources` |
| `go/state/logs_test.go` | `TestReadLogReadsLittleMoreThanItSends` | `state_client::log_history_reads_only_a_bounded_multiple_of_delivered_entries` |
| `go/state/native_test.go` | `TestNativeCommitsWithOutcome` | `keywire-sqlite::store::native_command_effects_commit_roll_back_and_replay_atomically` |
| `go/state/native_test.go` | `TestNativeDiscardedOnRejection` | `keywire-sqlite::store::native_command_effects_commit_roll_back_and_replay_atomically` |
| `go/state/native_test.go` | `TestNativeDiscardedOnHandlerError` | `keywire-sqlite::store::native_command_effects_commit_roll_back_and_replay_atomically` |
| `go/state/native_test.go` | `TestReplayDoesNotRewriteNative` | `keywire-sqlite::store::native_command_effects_commit_roll_back_and_replay_atomically` |
| `go/state/native_test.go` | `TestNativeReplayAfterExpiryRuns` | `keywire-sqlite::store::native_command_effects_commit_roll_back_and_replay_atomically` |
| `go/state/native_test.go` | `TestNativeIndeterminateStopsState` | `keywire-sqlite::store::indeterminate_native_command_commit_stops_state; state_client::an_indeterminate_command_commit_reports_unknown_outcome` |
| `go/state/native_test.go` | `TestNativeNilWithoutSupport` | `state_owned::memory_state_has_no_native_transaction_handle` |
| `go/state/native_test.go` | `TestNativeTxTyped` | `keywire-sqlite::store::native_command_effects_commit_roll_back_and_replay_atomically` |
| `go/state/native_test.go` | `TestNativeHandleDoneBeforeCommit` | `partial: keywire-sqlite::store::native_conformance (the command coordinator seal-before-outcome ordering remains)` |
| `go/state/outcome_test.go` | `TestOutcomeReadBackAccepted` | `state_client::command_server_replays_rejects_and_admits_before_payload` |
| `go/state/outcome_test.go` | `TestOutcomeReadBackRejected` | `state_client::command_server_replays_rejects_and_admits_before_payload` |
| `go/state/outcome_test.go` | `TestOutcomeReadBackUnknown` | `state_client::command_server_replays_rejects_and_admits_before_payload` |
| `go/state/outcome_test.go` | `TestOutcomeReadBackOwnKeyOnly` | `state_commands::command_keys_are_scoped_to_peer; state_client::command_server_replays_rejects_and_admits_before_payload` |
| `go/state/outcome_test.go` | `TestOutcomeReadBackForbidden` | `state_client::outcome_is_forbidden_when_only_owner_commands_are_registered; state_client::outcome_authorization_checks_the_recorded_name_and_hides_status_on_denial` |
| `go/state/outcome_test.go` | `TestOutcomeReadBackNamedCommand` | `state_client::outcome_authorization_checks_the_recorded_name_and_hides_status_on_denial` |
| `go/state/outcome_test.go` | `TestOutcomeReadBackPendingWhileBlocked` | `state_client::command_outcome_pending_and_reauthorization_during_handler` |
| `go/state/outcome_test.go` | `TestOutcomeReadBackPendingToCommitted` | `state_client::command_outcome_pending_and_reauthorization_during_handler` |
| `go/state/outcome_test.go` | `TestOutcomeReadBackDenyAll` | `state_client::outcome_authorization_checks_the_recorded_name_and_hides_status_on_denial` |
| `go/state/outcome_test.go` | `TestOutcomeReadBackUnknownAsksEmptyName` | `state_client::outcome_authorization_checks_the_recorded_name_and_hides_status_on_denial` |
| `go/state/outcome_test.go` | `TestOutcomeReadBackStoreSnapshot` | `state_store::outcome_read_sees_committed_snapshot; state_client::outcome_read_uses_committed_snapshot_during_another_update` |
| `go/state/outcome_test.go` | `TestOutcomeIDMustBe16Bytes` | `state_client::command_server_replays_rejects_and_admits_before_payload` |
| `go/state/outcome_test.go` | `TestAnswerBounds` | `state_client::response_text_bounds_apply_to_failures_rejections_and_outcomes` |
| `go/state/query_test.go` | `TestQueryAnswersOrSaysWhyNot` | `state_client::query_reports_application_internal_size_and_missing_errors` |
| `go/state/query_test.go` | `TestQueryAnswersSoManyAtOnce` | `state_client::query_concurrency_returns_busy_until_a_slot_is_released` |
| `go/state/query_test.go` | `TestClientOverPeerFollowsTheNode` | `state_client::peer_opener_redials_and_refuses_undeclared_services` |
| `go/state/query_test.go` | `TestClientNeedsADeclaredService` | `state_client::peer_opener_redials_and_refuses_undeclared_services (nil opener is unrepresentable in Rust)` |
| `go/state/read_timeout_test.go` | `TestReadTimeoutBoundsASlowPayload` | `state_client::query_read_timeout_releases_admission_and_resets_incomplete_payload; state_client::command_and_channel_read_timeouts_release_admission_and_reset` |
| `go/state/read_timeout_test.go` | `TestReadTimeoutDefaultsToRequestTimeout` | `state_client::default_read_timeout_is_the_configured_request_timeout; state_client::command_and_channel_read_timeouts_release_admission_and_reset` |
| `go/state/read_timeout_test.go` | `TestReadTimeoutIsChecked` | `state_client::payload_read_timeout_registration_checks_each_request_route; state::config::tests::request_options_refuse_out_of_range_values (negative Duration and log/blob options are unrepresentable)` |
| `go/state/read_timeout_test.go` | `TestRefusalInterruptsAReadTimeout` | `state_client::query_reauthorization_interrupts_payload_read_and_releases_admission; state_client::command_and_channel_read_timeouts_release_admission_and_reset` |
| `go/state/reauthorize_requests_test.go` | `TestReauthorizeWithholdsAQueryAnswer` | `state_client::reauthorization_cancels_an_active_query` |
| `go/state/reauthorize_requests_test.go` | `TestReauthorizeWithholdsACommandAnswer` | `state_client::command_outcome_pending_and_reauthorization_during_handler` |
| `go/state/reauthorize_requests_test.go` | `TestReauthorizeWithholdsARejectionCodedForbidden` | `state_client::reauthorization_withholds_application_forbidden_and_preserves_admission` |
| `go/state/reauthorize_requests_test.go` | `TestReauthorizeWithholdsAnOutcome` | `state_client::reauthorization_rechecks_an_inflight_outcome_authorization` |
| `go/state/reauthorize_requests_test.go` | `TestReauthorizeEndsALogReadBetweenPages` | `state_client::reauthorization_stops_log_history_between_source_pages` |
| `go/state/reauthorize_requests_test.go` | `TestReauthorizeEndsABlobReadBetweenChunks` | `state_client::reauthorization_stops_a_blob_read_between_chunks` |
| `go/state/reauthorize_requests_test.go` | `TestReauthorizeEndsABlobWrite` | `state_client::reauthorization_aborts_an_active_blob_upload` |
| `go/state/reauthorize_requests_test.go` | `TestReauthorizeDuringABlockedWrite` | `state_client::reauthorization_finishes_while_a_blob_response_is_flow_controlled` |
| `go/state/reauthorize_requests_test.go` | `TestReauthorizeKeepsAuthorizedRequests` | `state_client::query_response_waits_for_reauthorization; state_client::admitted_command_runs_while_reauthorization_waits; state_client::reauthorization_rechecks_an_inflight_outcome_authorization; state_client::reauthorization_stops_log_history_between_source_pages; state_client::reauthorization_stops_a_blob_read_between_chunks; state_client::reauthorization_aborts_an_active_blob_upload` |
| `go/state/role_test.go` | `TestDemotionDuringLoadDiscardsLoad` | `state::owned::replicas::tests::demotion_during_load_discards_owner_rows_even_after_repromotion` |
| `go/state/role_test.go` | `TestOwnerMemberOwnerDuringLoadDiscardsLoad` | `state::owned::replicas::tests::demotion_during_load_discards_owner_rows_even_after_repromotion` |
| `go/state/role_test.go` | `TestPromotionLoadRevalidated` | `state::owned::replicas::tests::demotion_during_load_discards_owner_rows_even_after_repromotion` |
| `go/state/role_test.go` | `TestLoadAfterCloseDoesNotOpen` | `state::owned::replicas::tests::demotion_during_load_discards_owner_rows_even_after_repromotion` |
| `go/state/role_test.go` | `TestLateLoadDoesNotReopenClosed` | `state::owned::replicas::tests::demotion_during_load_discards_owner_rows_even_after_repromotion` |
| `go/state/role_test.go` | `TestRoleChangeBetweenSnapshotAndWait` | `partial: state::owned::replicas::tests::demotion_during_load_discards_owner_rows_even_after_repromotion (no change injected specifically between snapshot and wait)` |
| `go/state/role_test.go` | `TestOwnerMadeMemberKeepsAdmitted` | `state::owned::replicas::tests::demoted_owner_keeps_admitted_collections_and_discards_owner_collections` |
| `go/state/role_test.go` | `TestInFlightMergeDoesNotRepublish` | `state::owned::replicas::tests::demotion_during_merge_discards_the_committed_row` |
| `go/state/role_test.go` | `TestDiscardAtVersionCapFails` | `partial: state::owned::replicas::tests::failed_role_discard_stops_state_and_keeps_store_rows (failure injection does not use the version cap)` |
| `go/state/role_test.go` | `TestRoleLossMidExchange` | `state::query_server::sync_routes::tests::role_loss_mid_exchange_resets_stream_and_discards_first_batch` |
| `go/state/role_test.go` | `TestBatchBeforeSummaryRefused` | `state_client::shared_sync_opener_refuses_batch_before_summary` |
| `go/state/role_test.go` | `TestOwnersSyncEveryInterval` | `state::query_server::sync_routes::tests::owners_replicate_on_interval_without_a_push; state::query_server::sync_routes::tests::owner_schedule_runs_at_connect_and_each_interval_without_changes` |
| `go/state/role_test.go` | `TestDiscardAtHeadResetsReader` | `state::owned::replicas::tests::role_discard_resets_subscriber_and_cursor_at_old_head` |
| `go/state/shared_test.go` | `TestSharedSyncAcrossTheNetwork` | `state_client::shared_replicas_exchange_and_follow_changes` |
| `go/state/shared_test.go` | `TestSharedWritesAndLimits` | `state::owned::replicas::tests::shared_local_writes_enforce_limits_and_keep_tombstones` |
| `go/state/shared_test.go` | `TestSharedAllowMayReadTheState` | `state::owned::replicas::tests::shared_allow_may_read_committed_state` |
| `go/state/shared_test.go` | `TestSharedOpenKeepsAndRefuses` | `state::owned::replicas::tests::reopening_keeps_tombstones_and_future_stamps; state::owned::replicas::tests::failed_initial_load_stops_state_without_discarding_rows` |
| `go/state/shared_test.go` | `TestSharedSyncsALargeValue` | `state_client::shared_intersection_and_asymmetric_limits` |
| `go/state/shared_test.go` | `TestSharedAsymmetricLimitsKeepOwnBounds` | `state_client::shared_intersection_and_asymmetric_limits` |
| `go/state/shared_test.go` | `TestSharedReopenKeepsEntries` | `state::owned::replicas::tests::reopening_keeps_tombstones_and_future_stamps` |
| `go/state/shared_test.go` | `TestSharedOpenKeepsEntriesAfterTheClockStepsBack` | `state::owned::replicas::tests::reopening_keeps_tombstones_and_future_stamps` |
| `go/state/shared_test.go` | `TestSharedServiceIsTheApplications` | `state_client::shared_replicas_exchange_and_follow_changes` |
| `go/state/shared_test.go` | `TestOwnersCollectionStaysOffMembers` | `partial: state::owned::replicas::tests::member_replica_starts_unsynced_and_owner_only_is_forbidden; state_client::shared_replicas_exchange_and_follow_changes (two-owner propagation remains)` |
| `go/state/shared_test.go` | `TestMemberEntriesForOwnersCollectionRefused` | `state_client::shared_sync_member_cannot_relay_another_writer` |
| `go/state/shared_test.go` | `TestDisjointDeclarationsSyncTheIntersection` | `state_client::shared_intersection_and_asymmetric_limits` |
| `go/state/shared_test.go` | `TestEmptyIntersection` | `state_client::shared_sync_rejects_malformed_batches_and_preserves_prior_batches` |
| `go/state/shared_test.go` | `TestSummaryBeforeBatches` | `state_client::shared_sync_sends_summary_before_sorted_batches` |
| `go/state/shared_test.go` | `TestSharedExchangeRefusals` | `state_client::shared_sync_rejects_malformed_batches_and_preserves_prior_batches` |
| `go/state/shared_test.go` | `TestUnorderedSummaryResets` | `state_client::shared_sync_rejects_malformed_batches_and_preserves_prior_batches` |
| `go/state/shared_test.go` | `TestDemotedOwnerDropsOwnersCollections` | `state::owned::replicas::tests::removal_discards_all_shared_rows_and_wakes_watchers` |
| `go/state/shared_test.go` | `TestMemberOpensWithoutOwnersRows` | `state::owned::replicas::tests::member_attachment_discards_stored_owner_only_rows` |
| `go/state/shared_test.go` | `TestAttachLifecycle` | `state::owned::replicas::tests::attachment_is_ready_once_and_feed_end_stops_state` |
| `go/state/shared_test.go` | `TestOwnerMemberOwnerDiscards` | `state_go_shared::shared_role_generation_refuses_old_replica_after_demotion` |
| `go/state/shared_test.go` | `TestFailedDiscardStopsState` | `state::owned::replicas::tests::failed_role_discard_stops_state_and_keeps_store_rows` |
| `go/state/shared_test.go` | `TestSharedSyncedFlag` | `state_client::shared_replicas_exchange_and_follow_changes` |
| `go/state/shared_test.go` | `TestReceivedTombstoneOfUnseenIdSurvivesReopen` | `state_go_shared::received_deletion_of_unseen_id_survives_reopen_and_beats_older_write` |
| `go/state/shared_test.go` | `TestPurgeSkipsReplacedTombstones` | `state_go_shared::purge_keeps_replaced_live_rows_and_newer_deletions` |
| `go/state/shared_test.go` | `TestQueuedBatchRecheckedAfterDemotion` | `state::owned::synchronization::tests::queued_batch_uses_the_peer_role_after_the_update_lock` |
| `go/state/sqlitestore/cmd/livebench/main_test.go` | `TestSmoke` | `n/a: Go-only livebench command and its reporting` |
| `go/state/sqlitestore/cmd/livebench/main_test.go` | `TestDeliveryDrain` | `n/a: Go-only livebench command and its reporting` |
| `go/state/sqlitestore/cmd/livebench/main_test.go` | `TestDeliveryDrainDeadline` | `n/a: Go-only livebench command and its reporting` |
| `go/state/sqlitestore/cmd/livebench/main_test.go` | `TestClientFailsAtEnd` | `n/a: Go-only livebench command and its reporting` |
| `go/state/sqlitestore/cmd/livebench/main_test.go` | `TestFlagsChecked` | `n/a: Go-only livebench command and its reporting` |
| `go/state/sqlitestore/cmd/livebench/main_test.go` | `TestHistogram` | `n/a: Go-only livebench command and its reporting` |
| `go/state/sqlitestore/drop_test.go` | `TestSQLiteDropUsage` | `partial: keywire-sqlite::store::repeated_drop_releases_collection_capacity_and_rollback_restores_it (State transaction path remains)` |
| `go/state/sqlitestore/drop_test.go` | `TestSQLiteDropFloorSurvivesReopen` | `partial: keywire-sqlite::store::conformance; state_owned::dropped_collections_reset_preexisting_cursors_and_wake_watchers (SQLite watch across reopening remains)` |
| `go/state/sqlitestore/stmt_test.go` | `TestUpdateClosesItsStatements` | `partial: keywire_sqlite::tests::statement_cache_is_new_after_every_update_outcome; keywire_sqlite::tests::transaction_reuses_its_prepared_statements (failed commit statement cleanup remains)` |
| `go/state/sqlitestore/stmt_test.go` | `TestNativeBetweenPreparedStatements` | `partial: keywire-sqlite::store::native_writes_commit_and_rollback_with_rows (open statement count remains)` |
| `go/state/sqlitestore/stmt_test.go` | `TestConcurrentUpdatesCloseTheirStatements` | `partial: keywire-sqlite::store::concurrent_updates_commit_and_rollback_without_leaks (open statement count remains)` |
| `go/state/sqlitestore/store_test.go` | `TestConformance` | `keywire-sqlite::store::conformance` |
| `go/state/sqlitestore/store_test.go` | `TestSQLitePrefix` | `keywire-sqlite::store::conformance; keywire-sqlite::store::prefix_limits_and_usage; keywire-sqlite::store::separate_custom_prefixes_have_independent_limits_and_no_default_tables` |
| `go/state/sqlitestore/store_test.go` | `TestSQLitePrefixChecked` | `keywire-sqlite::store::prefix_limits_and_usage` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteFailBeforeCommitKeepsNothing` | `keywire-sqlite::store::native_schema_changes_roll_back_with_store_rows` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteFailedCommitIndeterminate` | `keywire-sqlite::store::failed_transaction_end_discards_connection_and_stops_updates` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteRefusesAfterIndeterminate` | `keywire-sqlite::store::failed_transaction_end_discards_connection_and_stops_updates` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteFailedCommitDiscardsConn` | `keywire-sqlite::store::failed_transaction_end_discards_connection_and_stops_updates` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteNativeRefusesTxControl` | `keywire-sqlite::store::native_writes_commit_and_rollback_with_rows` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteNativeHasNoCommit` | `n/a: Go dynamic interface assertion; Rust native Tx exposes no commit or rollback methods` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteOneStatementOnly` | `keywire_sqlite::tests::statement_lexer; keywire_sqlite::tests::statement_refusal_categories_match_reference; keywire-sqlite::store::refused_native_sql_never_executes_a_statement_prefix` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteTriggersRefused` | `keywire_sqlite::tests::statement_lexer; keywire_sqlite::tests::statement_refusal_categories_match_reference` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteOpenResultsBounded` | `keywire-sqlite::store::native_open_results_are_bounded_and_released; keywire-sqlite::store::independently_held_native_results_obey_limits` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteOpenRollbackFailureDiscardsConn` | `keywire-sqlite::store::failed_open_rollback_discards_connection` |
| `go/state/sqlitestore/store_test.go` | `TestSQLitePageFetchesOnlyItsRows` | `partial: keywire-sqlite::store::page_reads_only_the_rows_within_its_bounds (allocation count is not measured)` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteStatementKinds` | `keywire_sqlite::tests::statement_refusal_categories_match_reference` |
| `go/state/sqlitestore/store_test.go` | `TestSQLitePoolOfOneRefused` | `keywire-sqlite::store::store_requires_two_simultaneous_connections` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteMemoryDatabaseRefused` | `keywire-sqlite::store::file_wal_and_schema_are_checked` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteRequiresWALAndFullSync` | `keywire-sqlite::store::file_wal_and_schema_are_checked; keywire-sqlite::store::factory_checks_file_and_each_connection_settings` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteChecksEveryUpdateConn` | `keywire-sqlite::store::factory_checks_file_and_each_connection_settings` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteDoesNotCloseDB` | `keywire-sqlite::store::close_keeps_external_database_and_committed_reads` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteReadsOffUpdateConn` | `keywire-sqlite::store::committed_usage_and_outcome_read_do_not_wait_for_update; keywire-sqlite::store::row_reads_during_update_see_only_committed_rows` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteReadsWithTwoConns` | `keywire-sqlite::store::row_reads_during_update_see_only_committed_rows` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteSchemaVersionChecked` | `keywire-sqlite::store::file_wal_and_schema_are_checked` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteCountsWithoutLoading` | `partial: keywire-sqlite::store::reopening_checks_stored_counts_against_new_limits (allocation measurement remains)` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteLimitsChecked` | `keywire-sqlite::store::version_ceiling_and_limits_validation (negative values are unrepresentable in Rust)` |
| `go/state/sqlitestore/store_test.go` | `TestSQLitePagesStopAtBytes` | `keywire-sqlite::store::page_reads_only_the_rows_within_its_bounds` |
| `go/state/sqlitestore/store_test.go` | `TestSQLiteSharesDatabaseWithAppTables` | `keywire-sqlite::store::native_writes_commit_and_rollback_with_rows` |
| `go/state/sqlitestore/store_test.go` | `TestStateUpdateWithNative` | `keywire-sqlite::store::native_command_effects_commit_roll_back_and_replay_atomically` |
| `go/state/sqlitestore/usage_test.go` | `TestUsageCountsTheTransactionsOwnWrites` | `keywire-sqlite::store::transaction_usage_tracks_writes_deletions_and_refusals` |
| `go/state/sqlitestore/usage_test.go` | `TestUsageInAStoreUpdate` | `keywire-sqlite::store::prefix_limits_and_usage` |
| `go/state/sqlitestore/usage_test.go` | `TestUsageAfterTheTransactionIsRefused` | `keywire-sqlite::store::native_writes_commit_and_rollback_with_rows; keywire-sqlite::store::close_keeps_external_database_and_committed_reads (retaining a borrowed transaction after its callback is unrepresentable)` |
| `go/state/sqlitestore/usage_test.go` | `TestCommittedUsageWaitsForNoUpdate` | `keywire-sqlite::store::committed_usage_and_outcome_read_do_not_wait_for_update` |
| `go/state/state_test.go` | `TestLiveRoutedByStorage` | `state_owned::live_storage_routes_rolls_back_and_starts_fresh; state_owned::limits_noop_deletes_and_drop` |
| `go/state/state_test.go` | `TestLiveNeverPersisted` | `state_owned::live_storage_routes_rolls_back_and_starts_fresh` |
| `go/state/state_test.go` | `TestFailedPersistentCommitDiscardsLive` | `state_owned::failed_persistent_commit_discards_staged_live_rows` |
| `go/state/state_test.go` | `TestLiveLimitsFailTheUpdate` | `state_owned::live_storage_routes_rolls_back_and_starts_fresh` |
| `go/state/state_test.go` | `TestCrashKeepsOutcomeLosesLive` | `state_owned::command_outcome_survives_reopening_while_live_effects_do_not` |
| `go/state/state_test.go` | `TestNotifiedOnlyAfterLivePublish` | `state_owned::durable_watch_is_notified_after_live_changes_are_published` |
| `go/state/state_test.go` | `TestTxStagingBounded` | `state_owned::transactions_copy_input_and_enforce_byte_budget; state_owned::limits_noop_deletes_and_drop` |
| `go/state/state_test.go` | `TestPrefixCollectionsBoundedByStore` | `state_owned::dropping_prefix_collections_releases_store_capacity` |
| `go/state/state_test.go` | `TestTxCopiesAndEnds` | `state_owned::transactions_copy_input_and_enforce_byte_budget (retaining a transaction after the callback is unrepresentable)` |
| `go/state/state_test.go` | `TestIndeterminateStopsState` | `partial: state_owned::stops_on_indeterminate_and_still_closes_store (committed durable rows, live publication, and watch wake remain)` |
| `go/state/state_test.go` | `TestOpenRefusesBadOptions` | `partial: state_edges::state_limit_boundaries_and_defaults; state::collections::tests (individual registrations remain)` |
| `go/state/state_test.go` | `TestRegistrationsFreeze` | `partial: state_client::log_server_tail_resume_trim_and_history (duplicate and invalid registrations remain)` |
| `go/state/state_test.go` | `TestUnusedStateStartsNothing` | `n/a: Rust futures and runtime tasks have no Go goroutine-count API` |
| `go/state/store_test.go` | `TestMemStoreBounded` | `state_store::bounded_updates_roll_back (negative limits are unrepresentable)` |
| `go/state/subscribe_test.go` | `TestRowsSnapshotThenChanges` | `state_client::owned_subscription_snapshots_resumes_and_follows_transactions` |
| `go/state/subscribe_test.go` | `TestRowsResumeSendsOnlyChanges` | `state_client::owned_subscription_snapshots_resumes_and_follows_transactions` |
| `go/state/subscribe_test.go` | `TestRowsResetWhenDeletionsCompacted` | `state_client::owned_subscription_resets_after_compaction_and_ignores_rollback` |
| `go/state/subscribe_test.go` | `TestRowsResetOnUnknownEpoch` | `state_owned::local_watch_snapshots_resumes_and_closes` |
| `go/state/subscribe_test.go` | `TestSlowSubscriberGetsLatestVersionOnly` | `partial: state_owned::local_watch_skips_intermediate_versions_and_resets_after_compaction (many large remote updates remain)` |
| `go/state/subscribe_test.go` | `TestClosingSubscriptionStopsIt` | `partial: state_owned::local_watch_snapshots_resumes_and_closes (remote idle and flow-controlled subscriptions remain)` |
| `go/state/subscribe_test.go` | `TestCommandWakesSubscribers` | `state_client::commands_notify_owned_subscribers_after_commit` |
| `go/state/subscribe_test.go` | `TestResetRestartsWhenFloorPassesItsCursor` | `state_owned::watch_restarts_a_snapshot_overtaken_by_compaction` |
| `go/state/subscribe_test.go` | `TestResumeResetsWhenFloorPasses` | `state_owned::local_watch_skips_intermediate_versions_and_resets_after_compaction` |
| `go/state/subscribe_test.go` | `TestCompactionCommitsWithWrite` | `state_owned::update_rollback_and_compaction` |
| `go/state/subscribe_test.go` | `TestResetRestartsOnEpochChange` | `state_owned::watch_restarts_a_snapshot_when_the_store_epoch_changes` |
| `go/state/subscribe_test.go` | `TestEndedSubscriptionsHoldNoWake` | `partial: state::owned::work_tests::closed_watch_releases_its_pending_wake (remote subscriptions remain)` |
| `go/state/subscribe_test.go` | `TestWatchCloseEndsNext` | `state::owned::work_tests::closed_watch_releases_its_pending_wake` |
| `go/state/vectors_test.go` | `TestFrameVectors` | `partial: state_vectors::frame_vectors (fixture generation is not checked)` |
| `go/state/vectors_test.go` | `TestCommandVectors` | `partial: state_vectors::command_vectors (fixture generation is not checked)` |
| `go/state/vectors_test.go` | `TestFrameBoundCoversTheLargestMessages` | `state_go_wire::derived_bound_covers_largest_messages` |
