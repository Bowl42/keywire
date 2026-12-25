export const version = 1;
export const envelopeHeaderSize = 97;
export const minEnvelopeSize = 98;
export const maxEnvelopeSize = 1536;
export const maxPayloadSize = maxEnvelopeSize - envelopeHeaderSize;
export const maxBatch = 512;
export const maxOwners = 32;
export const maxRecords = 2048;
export const maxRosterSize = 3 << 20;
export const maxMembers = 256;
export const maxRevokes = 512;
export const maxCredentials = 16;
export const maxOwnerDepth = 8;
export const maxEndpoints = 6;
export const minEndpointSize = 6;
export const maxEndpointSize = 128;
export const maxNameSize = 64;
export const maxMeta = 256;
export const nodeIdSize = 16;
export const maxPins = 32;
export const maxInteger = 2 ** 53 - 1;
export const memberGrace = 5 * 60 * 1000;
export const memberRetention = 7 * 24 * 60 * 60 * 1000;
export const maxMemberLifetime = 31 * 24 * 60 * 60 * 1000;
export const revokeRetention = 60 * 24 * 60 * 60 * 1000;
export const maxServices = 256;
// maxServiceRecords bounds what services take of maxRecords: their records,
// of every owner, and the node records they sign. The rest is left for what
// takes a key away, and for owners and members.
export const maxServiceRecords = 1024;
// maxServiceLifetime and memberRetention together, for which a service
// record is kept from its seq, stay below revokeRetention, so that no
// record outlives the revoke of its key.
export const maxServiceLifetime = 45 * 24 * 60 * 60 * 1000;
export const maxApp = 64;
export const relayIdSize = 32;
// serviceBuckets is how many digests the records services sign have.
export const serviceBuckets = 64;

export const maxRelays = 2;
