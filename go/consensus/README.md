# Consensus groups in Go

`consensus` defines the plugin contract. `consensus/raft` orders entries using
etcd raft and a local write-ahead log. `consensus/group` drives the plugin
and applies committed entries to a caller-supplied machine. `consensus/groupnet`
transports batches and snapshots over a keywire extension.

## Starting a member

Assign a service byte from the extension range and a namespace shared by the
group. Give each local group its own directory and durable store. Use the same
stable, nonzero node number mapping on every device. `Others` must return all
other currently admitted owner NodeIDs in the network, including new joiners.
The transport checks the authenticated peer against the unique full NodeID for
the number. A collision or a match with the local number prevents delivery.

The following setup uses a network configuration with an owner identity and a
roster. The caller supplies `routes` of type `groupnet.Config`, including its
service, namespace, local NodeID, ID mapping and peer list.

```go
func start(ctx context.Context, cfg keywire.Config, routes groupnet.Config,
    directory, networkID string, store group.Store, witness bool,
) (*keywire.Network, *group.Node, error) {
    var network *keywire.Network
    routes.Open = func(ctx context.Context, id keywire.NodeID, service byte) (*keywire.Stream, error) {
        owner, ok := cfg.Roster.Owner(id)
        if !ok {
            return nil, errors.New("unknown owner")
        }
        return network.OpenExtensionStream(ctx, owner.NoiseKey, service)
    }
    transport, err := groupnet.New(ctx, routes)
    if err != nil {
        return nil, nil, err
    }
    cfg.Extensions = append(cfg.Extensions, transport.Extension())
    network, err = keywire.New(cfg)
    if err != nil {
        return nil, nil, err
    }
    node, err := group.New(ctx, group.Config{
        Self: routes.ID(routes.Self), Network: networkID, Witness: witness,
        Dir: directory, Store: store, Transport: transport, Clock: group.SystemClock(),
        Plugin: func(host consensus.Host) consensus.Plugin {
            return raft.New(host, raft.Relayed)
        },
    })
    if err != nil {
        network.Close()
        return nil, nil, err
    }
    err = node.Start()
    if err == nil || errors.Is(err, group.ErrNotMember) {
        err = transport.Bind(node)
    }
    if err != nil {
        node.Stop()
        network.Close()
        return nil, nil, err
    }
    return network, node, nil
}
```

Run `node.Run(ctx)` or call `node.Tick()` every `group.Tick` (200 ms).
Cancel the lifetime context at shutdown, wait for the loop to exit, then call
`node.Stop()` and close the network. A caller managing background workers can
provide the same launcher to both configurations through `Go`.

## Membership and recovery

`Start` resumes the saved machine and log or an unfinished join. An empty
member returns `group.ErrNotMember` and waits for an explicit `Form` or `Join`.
Both operations replace local state. A member that loses its voting history
must stop on `consensus.ErrLostState`. An unfinished join that loses its log
resumes with a fresh raft ID. Send the updated ID to the leader for admission.

For initial formation call `FormRaftID()` on each participating node and put
its result in `Member.Raft` alongside the stable `Member.ID` and role. Pass
the same list and epoch to each node's `Form`. Each node consumes its saved
ID before formatting the log. Collect the IDs again after a failed formation.

For admission, call `Join` with the current epoch and
a list including the joining node. Preserve the other members' raft IDs.
The join persists a fresh local raft ID. Send `node.Status().Raft` through
the application's admission flow to the leader, which supplies it in
`consensus.Change.Raft` to `ChangeMembers`. Wait for `Changing.Done()`
before reading `Changing.Err()`. A learner can be staged again under a fresh
ID. Remove a voting member before admitting it under a different raft ID.

## Application state

Implement `group.Machine` with deterministic codecs, hashing, operation
identity and retry handling. `Prepare` and `Apply` must agree on the operation
key and digest. A skipped entry still advances the applied index. Keep the
applied index, operation ledger and application data in the same durable
transaction. `Store.Save` replaces the whole machine and `Store.Flush` persists
the changes from a committed batch. A failed update stops the group.

`Write` waits for a durable result. Retry an uncertain write with the same
operation identity. `Query` reads local data and `QueryLinear` waits for a
quorum-confirmed index to apply. `Fresh` reports recent confirmation and
`Diverged` records a disagreement between state hashes at a common index.

Bound encoded proposals to 96 KiB and transferred snapshots to 16 MiB.
The group allows 1,024 pending reads and writes combined. Each peer queue
holds up to 256 messages. The transport drops excess traffic and relies on
the consensus protocol to retransmit. Deploy the same extension framing and
machine codec to every participant.
