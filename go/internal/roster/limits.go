package roster

import "time"

const (
	Version            = 1
	EnvelopeHeaderSize = 97
	MinEnvelopeSize    = 98
	MaxEnvelopeSize    = 1536
	MaxPayloadSize     = MaxEnvelopeSize - EnvelopeHeaderSize
	MaxBatch           = 512
	MaxOwners          = 32
	MaxRecords         = 2048
	MaxRosterSize      = 3 << 20
	MaxMembers         = 256
	MaxRevokes         = 512
	MaxCredentials     = 16
	MaxOwnerDepth      = 8
	MaxEndpoints       = 6
	MaxRelays          = 2
	MinEndpointSize    = 6
	MaxEndpointSize    = 128
	MaxNameSize        = 64
	MaxMeta            = 256
	NodeIDSize         = 16
	MaxPins            = 32
	MaxInteger         = 1<<53 - 1
	MemberGrace        = 5 * time.Minute
	MemberRetention    = 7 * 24 * time.Hour
	MaxMemberLifetime  = 31 * 24 * time.Hour
	RevokeRetention    = 60 * 24 * time.Hour
	MaxServices        = 256
	// MaxServiceRecords bounds what services take of MaxRecords: their
	// records, of every owner, and the node records they sign. The rest is
	// left for what takes a key away, and for owners and members.
	MaxServiceRecords = 1024
	// MaxServiceLifetime and MemberRetention together, for which a service
	// record is kept from its seq, stay below RevokeRetention, so that no
	// record outlives the revoke of its key.
	MaxServiceLifetime = 45 * 24 * time.Hour
	// MaxSeqLead is how far ahead of the clock an owner signs to outrank
	// another's record. A record signed that far ahead still goes before a
	// revoke of its key signed now, and a key that signed further ahead
	// cannot make another spend its seqs.
	MaxSeqLead  = RevokeRetention - MaxServiceLifetime - MemberRetention
	MaxApp      = 64
	RelayIDSize = 32
)
