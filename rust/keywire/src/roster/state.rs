//! Bounded roster state and record merging.
use super::{
    network_id,
    record::{self, Record},
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Maximum number of records accepted in one merge.
pub const MAX_BATCH: usize = 512;
/// Maximum retained records.
pub const MAX_RECORDS: usize = 2048;
/// Maximum owner signing keys, including removed owners.
pub const MAX_OWNERS: usize = 32;
/// Maximum admitted members.
pub const MAX_MEMBERS: usize = 256;
/// Maximum retained revocations.
pub const MAX_REVOKES: usize = 512;
/// Maximum records in a credential chain.
pub const MAX_CREDENTIALS: usize = 16;
/// Maximum owner grant chain depth.
pub const MAX_OWNER_DEPTH: usize = 8;
const MEMBER_GRACE: i64 = 5 * 60 * 1000;
const MEMBER_RETENTION: i64 = 7 * 24 * 60 * 60 * 1000;
const REVOKE_RETENTION: i64 = 60 * 24 * 60 * 60 * 1000;

/// Caller-selected roster bounds and retention durations in milliseconds.
/// Defaults match the protocol limits; capacity limits cannot exceed them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum inputs in one merge.
    pub batch: usize,
    /// Maximum retained records.
    pub records: usize,
    /// Maximum ever-owner keys.
    pub owners: usize,
    /// Maximum admitted members.
    pub members: usize,
    /// Maximum revocations.
    pub revokes: usize,
    /// Maximum roster change watchers.
    pub watchers: usize,
    /// Maximum credential records.
    pub credentials: usize,
    /// Maximum owner chain depth.
    pub owner_depth: usize,
    /// Member admission grace in milliseconds.
    pub member_grace_ms: i64,
    /// Retention after member expiration in milliseconds.
    pub member_retention_ms: i64,
    /// Retention of unreferenced revocations in milliseconds.
    pub revoke_retention_ms: i64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            batch: MAX_BATCH,
            records: MAX_RECORDS,
            owners: MAX_OWNERS,
            members: MAX_MEMBERS,
            revokes: MAX_REVOKES,
            watchers: 64,
            credentials: MAX_CREDENTIALS,
            owner_depth: MAX_OWNER_DEPTH,
            member_grace_ms: MEMBER_GRACE,
            member_retention_ms: MEMBER_RETENTION,
            revoke_retention_ms: REVOKE_RETENTION,
        }
    }
}
impl Limits {
    fn valid(self) -> bool {
        self.batch <= MAX_BATCH
            && self.records <= MAX_RECORDS
            && self.owners <= MAX_OWNERS
            && self.members <= MAX_MEMBERS
            && self.revokes <= MAX_REVOKES
            && self.watchers <= 64
            && self.credentials <= MAX_CREDENTIALS
            && self.owner_depth <= MAX_OWNER_DEPTH
            && self.member_grace_ms >= 0
            && self.member_retention_ms >= 0
            && self.revoke_retention_ms >= 0
    }
}

/// Role assigned to an admitted device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// A member device.
    Member,
    /// An owner device.
    Owner,
    /// A peer admitted through a guest share, outside the roster.
    Guest,
}

/// An owner and its effective node information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// Signing key.
    pub signing_key: [u8; 32],
    /// Noise static key.
    pub noise_key: [u8; 32],
    /// Stable node identifier.
    pub node_id: [u8; 16],
    /// Display name.
    pub name: String,
    /// Application metadata.
    pub meta: Vec<u8>,
    /// Direct endpoints.
    pub endpoints: Vec<String>,
    /// Relay endpoints.
    pub relays: Vec<String>,
    /// Another active owner claims the node ID.
    pub conflict: bool,
}
/// An admitted member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Noise static key.
    pub noise_key: [u8; 32],
    /// Display name.
    pub name: String,
    /// Application metadata.
    pub meta: Vec<u8>,
    /// Expiration in Unix milliseconds.
    pub expires_ms: u64,
    /// Record sequence.
    pub seq: u64,
    /// Record signer.
    pub signer: [u8; 32],
    /// Optional signing key, or zero.
    pub signing_key: [u8; 32],
    /// Whether membership is temporary.
    pub temporary: bool,
}
/// One input's merge result.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InputResult {
    /// Record was accepted.
    pub accepted: bool,
    /// Refusal code, when refused.
    pub code: Option<&'static str>,
    /// Input added a record that survived retention.
    pub changed: bool,
}
/// Results of a merge.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApplyResult {
    /// Results in input order.
    pub results: Vec<InputResult>,
    /// The retained set changed.
    pub changed: bool,
}
/// A failed atomic merge, including per-input results when available.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApplyError {
    /// A merge exceeded a configured roster limit.
    #[error("roster: limit")]
    Limit {
        /// Per-input results for the rejected merge.
        result: ApplyResult,
    },
}
impl ApplyError {
    /// Protocol refusal code.
    pub fn code(&self) -> &'static str {
        "limit"
    }
    /// Results for the rejected merge.
    pub fn result(&self) -> &ApplyResult {
        match self {
            Self::Limit { result } => result,
        }
    }
}
/// A failed restore, including any per-input merge results.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RestoreError {
    /// Restore failed with a protocol refusal code.
    #[error("roster: {code}")]
    Refused {
        /// Protocol refusal code.
        code: &'static str,
        /// Results available when the failure occurred.
        result: ApplyResult,
    },
}
impl RestoreError {
    /// Returns the protocol refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Refused { code, .. } => code,
        }
    }
    /// Returns per-input results for the attempted restore.
    pub fn result(&self) -> &ApplyResult {
        match self {
            Self::Refused { result, .. } => result,
        }
    }
}
/// A signer's digest of retained record IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerDigest {
    /// Signing key.
    pub signer: [u8; 32],
    /// Maximum sequence.
    pub max_seq: u64,
    /// SHA-256 of the sorted record IDs.
    pub digest: [u8; 32],
}
#[derive(Debug, Clone, Default)]
struct Graph {
    genesis: Option<usize>,
    ever: BTreeSet<[u8; 32]>,
    removed: BTreeSet<[u8; 32]>,
    active: BTreeSet<[u8; 32]>,
}
#[derive(Debug, Clone)]
struct Admission {
    role: Role,
    name: String,
    record: usize,
}
/// A roster's retained records and cached admissions. Times are Unix milliseconds.
#[derive(Debug, Clone)]
pub struct State {
    network: [u8; 32],
    domain: String,
    limits: Limits,
    records: Vec<Record>,
    graph: Graph,
    admitted: BTreeMap<[u8; 32], Admission>,
    owners: Vec<Owner>,
}
fn key(bytes: &[u8]) -> [u8; 32] {
    let mut k = [0; 32];
    if bytes.len() == 32 {
        k.copy_from_slice(bytes);
    }
    k
}
fn node(bytes: &[u8]) -> [u8; 16] {
    let mut k = [0; 16];
    if bytes.len() == 16 {
        k.copy_from_slice(bytes);
    }
    k
}
fn higher(a: &Record, b: &Record, expiry: bool) -> bool {
    (
        if expiry { a.payload.expires_ms } else { 0 },
        a.payload.seq,
        a.id,
    ) > (
        if expiry { b.payload.expires_ms } else { 0 },
        b.payload.seq,
        b.id,
    )
}
fn fresh(expires: u64, now: i64, grace: i64) -> bool {
    let cutoff = now.saturating_sub(grace);
    cutoff < 0 || expires > cutoff as u64
}
fn old(expires: u64, now: i64, retention: i64) -> bool {
    let cutoff = now.saturating_sub(retention);
    cutoff > 0 && expires < cutoff as u64
}
fn discover(records: &[Record]) -> Graph {
    let mut g = Graph::default();
    for (i, r) in records.iter().enumerate() {
        if r.payload.kind == 3
            && r.signer == key(&r.payload.subject_signing_key)
            && g.genesis.is_none_or(|j| higher(r, &records[j], false))
        {
            g.genesis = Some(i);
        }
    }
    let Some(genesis) = g.genesis else {
        return g;
    };
    let root = records[genesis].signer;
    g.ever = closure(records, root, &BTreeSet::new());
    for r in records {
        if r.payload.kind == 4 && g.ever.contains(&r.signer) {
            g.removed.insert(key(&r.payload.subject_signing_key));
        }
    }
    g.active = closure(records, root, &g.removed);
    g
}
fn closure(records: &[Record], root: [u8; 32], removed: &BTreeSet<[u8; 32]>) -> BTreeSet<[u8; 32]> {
    let mut found = BTreeSet::new();
    let mut queue = VecDeque::new();
    found.insert(root);
    queue.push_back(root);
    while let Some(signer) = queue.pop_front() {
        for r in records
            .iter()
            .filter(|r| r.payload.kind == 3 && r.signer == signer)
        {
            let subject = key(&r.payload.subject_signing_key);
            if !removed.contains(&subject) && found.insert(subject) {
                queue.push_back(subject);
            }
        }
    }
    found
}
type RetentionKey = (i32, [u8; 32], [u8; 32]);
fn retain(
    records: Vec<Record>,
    removed: &BTreeSet<[u8; 32]>,
    now: i64,
    limits: Limits,
) -> Vec<Record> {
    let mut best: BTreeMap<RetentionKey, Record> = BTreeMap::new();
    for r in records {
        let kind = r.payload.kind;
        if removed.contains(&r.signer) && [1, 5, 6].contains(&kind)
            || kind == 1 && old(r.payload.expires_ms, now, limits.member_retention_ms)
        {
            continue;
        }
        let k = match kind {
            1 => (kind, key(&r.payload.subject_noise_key), r.signer),
            3 => (kind, key(&r.payload.subject_signing_key), r.signer),
            5 | 6 => (kind, [0; 32], r.signer),
            2 => (kind, key(&r.payload.subject_noise_key), [0; 32]),
            4 => (kind, key(&r.payload.subject_signing_key), [0; 32]),
            _ => continue,
        };
        if best.get(&k).is_none_or(|prev| {
            if kind == 2 || kind == 4 {
                r.id < prev.id
            } else {
                higher(&r, prev, kind == 1)
            }
        }) {
            best.insert(k, r);
        }
    }
    let subjects: BTreeSet<_> = best
        .values()
        .filter(|r| r.payload.kind == 1 || r.payload.kind == 3)
        .map(|r| key(&r.payload.subject_noise_key))
        .collect();
    let mut result: Vec<_> = best
        .into_iter()
        .filter(|(k, r)| {
            k.0 != 2
                || fresh(r.payload.seq, now, limits.revoke_retention_ms)
                || subjects.contains(&k.1)
        })
        .map(|(_, r)| r)
        .collect();
    result.sort_by_key(|r| r.id);
    result
}
impl State {
    /// Creates an empty roster for a network and signature domain.
    pub fn new(network: [u8; 32], domain: &str) -> Result<Self, super::DomainError> {
        network_id(&[0; 32], domain)?;
        Ok(Self::empty(network, domain, Limits::default()))
    }
    /// Creates an empty roster with caller-selected bounds.
    pub fn with_limits(
        network: [u8; 32],
        domain: &str,
        limits: Limits,
    ) -> Result<Self, record::Error> {
        network_id(&[0; 32], domain).map_err(|_| record::Error::Code("domain"))?;
        if !limits.valid() {
            return Err(record::Error::Code("limit"));
        }
        Ok(Self::empty(network, domain, limits))
    }
    fn empty(network: [u8; 32], domain: &str, limits: Limits) -> Self {
        Self {
            network,
            domain: domain.to_owned(),
            limits,
            records: Vec::new(),
            graph: Graph::default(),
            admitted: BTreeMap::new(),
            owners: Vec::new(),
        }
    }
    /// Returns this roster's configured bounds.
    pub fn limits(&self) -> Limits {
        self.limits
    }
    /// Returns retained envelopes, in record-ID order.
    pub fn records(&self) -> Vec<Vec<u8>> {
        self.records.iter().map(|r| r.envelope.clone()).collect()
    }
    /// Merges a batch atomically if roster limits permit.
    pub fn apply(&mut self, envs: &[Vec<u8>], now: i64) -> Result<ApplyResult, ApplyError> {
        self.apply_inner(envs, now, self.limits.batch, false)
    }
    /// Merges only owner grants, removals, and revocations.
    pub fn apply_revocations(
        &mut self,
        envs: &[Vec<u8>],
        now: i64,
    ) -> Result<ApplyResult, ApplyError> {
        self.apply_inner(envs, now, self.limits.batch, true)
    }
    fn apply_inner(
        &mut self,
        envs: &[Vec<u8>],
        now: i64,
        limit: usize,
        only_revokes: bool,
    ) -> Result<ApplyResult, ApplyError> {
        if envs.len() > limit {
            return Err(ApplyError::Limit {
                result: ApplyResult::default(),
            });
        }
        let mut result = ApplyResult {
            results: vec![InputResult::default(); envs.len()],
            changed: false,
        };
        let mut candidates = self.records.clone();
        let mut inputs: Vec<Option<Record>> = vec![None; envs.len()];
        let mut duplicates = vec![false; envs.len()];
        for (i, env) in envs.iter().enumerate() {
            if (98..=record::MAX_ENVELOPE_SIZE).contains(&env.len()) {
                let id: [u8; 32] = Sha256::digest(env).into();
                if let Some(r) = candidates.iter().find(|r| r.id == id) {
                    inputs[i] = Some(r.clone());
                    duplicates[i] = true;
                    continue;
                }
            }
            let parsed = record::parse(env, &self.network, &self.domain).and_then(|r| {
                if only_revokes && ![2, 3, 4].contains(&r.payload.kind) {
                    return Err(record::Error::Code("kind"));
                }
                if r.payload.kind == 3
                    && r.signer == key(&r.payload.subject_signing_key)
                    && network_id(&r.signer, &self.domain)
                        .map_err(|_| record::Error::Code("domain"))?
                        != self.network
                {
                    return Err(record::Error::Code("genesis"));
                }
                if r.payload.kind == 4
                    && network_id(&key(&r.payload.subject_signing_key), &self.domain)
                        .map_err(|_| record::Error::Code("domain"))?
                        == self.network
                {
                    return Err(record::Error::Code("genesis"));
                }
                if r.payload.kind == 1
                    && old(r.payload.expires_ms, now, self.limits.member_retention_ms)
                {
                    return Err(record::Error::Code("expired"));
                }
                Ok(r)
            });
            match parsed {
                Ok(r) => {
                    candidates.push(r.clone());
                    inputs[i] = Some(r);
                }
                Err(e) => result.results[i].code = Some(e.code()),
            }
        }
        let graph = discover(&candidates);
        let mut accepted: BTreeMap<_, _> =
            self.records.iter().cloned().map(|r| (r.id, r)).collect();
        for (i, r) in inputs.iter().enumerate() {
            if let Some(r) = r {
                if !graph.ever.contains(&r.signer) && !self.records.iter().any(|old| old.id == r.id)
                {
                    result.results[i].code = Some("not_owner");
                    continue;
                }
                result.results[i].accepted = true;
                accepted.insert(r.id, r.clone());
            }
        }
        let retained = retain(
            accepted.into_values().collect(),
            &graph.removed,
            now,
            self.limits,
        );
        let mut next = Self::empty(self.network, &self.domain, self.limits);
        next.records = retained;
        next.rebuild();
        if next.graph.ever.len() > self.limits.owners
            || next.records.len() > self.limits.records
            || next.members(now).len() > self.limits.members
            || next.records.iter().filter(|r| r.payload.kind == 2).count() > self.limits.revokes
        {
            for (i, input) in inputs.iter().enumerate() {
                if let Some(r) = input
                    && result.results[i].accepted
                    && !self.records.iter().any(|old| old.id == r.id)
                {
                    result.results[i] = InputResult {
                        accepted: false,
                        code: Some("limit"),
                        changed: false,
                    };
                }
            }
            return Err(ApplyError::Limit { result });
        }
        result.changed = self
            .records
            .iter()
            .map(|r| r.id)
            .ne(next.records.iter().map(|r| r.id));
        for (i, r) in inputs.iter().enumerate() {
            if let Some(r) = r {
                result.results[i].changed = result.results[i].accepted
                    && !duplicates[i]
                    && next.records.iter().any(|x| x.id == r.id);
            }
        }
        *self = next;
        Ok(result)
    }
    fn rebuild(&mut self) {
        self.graph = discover(&self.records);
        self.admitted.clear();
        self.owners.clear();
        let mut revoked = BTreeSet::new();
        let mut blocked = BTreeSet::new();
        let mut adds = BTreeMap::<[u8; 32], usize>::new();
        let mut nodes = BTreeMap::<[u8; 32], usize>::new();
        let mut members = BTreeMap::<[u8; 32], usize>::new();
        for (i, r) in self.records.iter().enumerate() {
            if r.payload.kind == 2 && self.graph.ever.contains(&r.signer) {
                revoked.insert(key(&r.payload.subject_noise_key));
            }
            if !self.graph.active.contains(&r.signer) {
                continue;
            }
            let (map, k, expiry) = match r.payload.kind {
                3 => (&mut adds, key(&r.payload.subject_signing_key), false),
                5 => (&mut nodes, r.signer, false),
                1 => (&mut members, key(&r.payload.subject_noise_key), true),
                _ => continue,
            };
            if map
                .get(&k)
                .is_none_or(|j| higher(r, &self.records[*j], expiry))
            {
                map.insert(k, i);
            }
        }
        for (k, i) in &adds {
            if self.graph.removed.contains(k) {
                blocked.insert(key(&self.records[*i].payload.subject_noise_key));
            }
        }
        for (noise, i) in members {
            if !revoked.contains(&noise) && !blocked.contains(&noise) {
                self.admitted.insert(
                    noise,
                    Admission {
                        role: Role::Member,
                        name: self.records[i].payload.name.clone(),
                        record: i,
                    },
                );
            }
        }
        for signer in &self.graph.active {
            if let Some(&i) = adds.get(signer) {
                let r = &self.records[i];
                let info = nodes.get(signer).map(|j| &self.records[*j].payload);
                self.owners.push(Owner {
                    signing_key: *signer,
                    noise_key: key(&r.payload.subject_noise_key),
                    node_id: node(&r.payload.node_id),
                    name: info.map_or(&r.payload.name, |p| &p.name).clone(),
                    meta: info.map_or_else(Vec::new, |p| p.meta.to_vec()),
                    endpoints: info.map_or_else(Vec::new, |p| p.endpoints.clone()),
                    relays: info.map_or_else(Vec::new, |p| p.relays.clone()),
                    conflict: false,
                });
            }
        }
        for i in 0..self.owners.len() {
            let owner = &self.owners[i];
            let conflict = self
                .owners
                .iter()
                .filter(|o| o.node_id == owner.node_id)
                .count()
                > 1;
            let noise = owner.noise_key;
            let signer = owner.signing_key;
            let name = owner.name.clone();
            self.owners[i].conflict = conflict;
            if revoked.contains(&noise) || conflict {
                self.admitted.remove(&noise);
                continue;
            }
            if let Some(&idx) = adds.get(&signer)
                && self.admitted.get(&noise).is_none_or(|a| {
                    a.role != Role::Owner
                        || higher(&self.records[idx], &self.records[a.record], false)
                })
            {
                self.admitted.insert(
                    noise,
                    Admission {
                        role: Role::Owner,
                        name,
                        record: idx,
                    },
                );
            }
        }
    }
    /// Checks admission at a clock time, including the member grace period.
    pub fn admit(&self, noise: &[u8; 32], now: i64) -> Option<(Role, &str)> {
        let a = self.admitted.get(noise)?;
        if a.role == Role::Member
            && !fresh(
                self.records[a.record].payload.expires_ms,
                now,
                self.limits.member_grace_ms,
            )
        {
            return None;
        }
        Some((a.role, &a.name))
    }
    /// Returns the stable node ID for an owner whose node ID is not in conflict.
    pub fn node_of(&self, noise: &[u8; 32]) -> Option<[u8; 16]> {
        self.owners
            .iter()
            .find(|owner| &owner.noise_key == noise && !owner.conflict)
            .map(|owner| owner.node_id)
    }
    /// Returns the active owners in signing-key order.
    pub fn owners(&self) -> &[Owner] {
        &self.owners
    }
    /// Returns admitted members in Noise-key order.
    pub fn members(&self, now: i64) -> Vec<Member> {
        self.admitted
            .iter()
            .filter_map(|(noise, a)| {
                let r = &self.records[a.record];
                if a.role != Role::Member
                    || !fresh(r.payload.expires_ms, now, self.limits.member_grace_ms)
                {
                    return None;
                }
                Some(Member {
                    noise_key: *noise,
                    name: a.name.clone(),
                    meta: r.payload.meta.to_vec(),
                    expires_ms: r.payload.expires_ms,
                    seq: r.payload.seq,
                    signer: r.signer,
                    signing_key: key(&r.payload.subject_signing_key),
                    temporary: r.payload.temporary,
                })
            })
            .collect()
    }
    /// Whether an ever-owner revoked a Noise key.
    pub fn revoked(&self, noise: &[u8; 32]) -> bool {
        self.records.iter().any(|r| {
            r.payload.kind == 2
                && self.graph.ever.contains(&r.signer)
                && key(&r.payload.subject_noise_key) == *noise
        })
    }
    /// Returns the effective network name.
    pub fn network_name(&self) -> Option<&str> {
        self.records
            .iter()
            .filter(|r| r.payload.kind == 6 && self.graph.active.contains(&r.signer))
            .max_by_key(|r| (r.payload.seq, r.signer))
            .map(|r| r.payload.name.as_str())
    }
    /// Returns sorted signer digests over retained records.
    pub fn digests(&self) -> Vec<SignerDigest> {
        let mut grouped: BTreeMap<[u8; 32], (u64, Sha256)> = BTreeMap::new();
        for r in &self.records {
            let entry = grouped
                .entry(r.signer)
                .or_insert_with(|| (0, Sha256::new()));
            entry.0 = entry.0.max(r.payload.seq);
            entry.1.update(r.id);
        }
        grouped
            .into_iter()
            .map(|(signer, (max_seq, h))| SignerDigest {
                signer,
                max_seq,
                digest: h.finalize().into(),
            })
            .collect()
    }
    /// Returns records signed by one owner, sorted by ID.
    pub fn signer_records(&self, signer: &[u8; 32]) -> Vec<Vec<u8>> {
        self.records
            .iter()
            .filter(|r| &r.signer == signer)
            .map(|r| r.envelope.clone())
            .collect()
    }
}

/// An admitted statement signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signatory {
    /// Admitted role.
    pub role: Role,
    /// Noise static key.
    pub noise: [u8; 32],
    /// Display name.
    pub name: String,
    /// Owner node ID, or zero for a member.
    pub node: [u8; 16],
}
impl State {
    fn parents(&self) -> (BTreeMap<[u8; 32], usize>, BTreeMap<[u8; 32], usize>) {
        let mut depth = BTreeMap::new();
        let mut parents = BTreeMap::new();
        let Some(genesis) = self.graph.genesis else {
            return (depth, parents);
        };
        let root = self.records[genesis].signer;
        depth.insert(root, 0);
        parents.insert(root, genesis);
        let mut queue = VecDeque::new();
        queue.push_back(root);
        while let Some(signer) = queue.pop_front() {
            for (i, r) in self
                .records
                .iter()
                .enumerate()
                .filter(|(_, r)| r.payload.kind == 3 && r.signer == signer)
            {
                let subject = key(&r.payload.subject_signing_key);
                if !self.graph.active.contains(&subject) || subject == root {
                    continue;
                }
                let d = depth[&signer] + 1;
                if let std::collections::btree_map::Entry::Vacant(entry) = depth.entry(subject) {
                    entry.insert(d);
                    parents.insert(subject, i);
                    queue.push_back(subject);
                } else if depth[&subject] == d && higher(r, &self.records[parents[&subject]], false)
                {
                    parents.insert(subject, i);
                }
            }
        }
        (depth, parents)
    }
    fn chain(
        &self,
        mut signer: [u8; 32],
        mut out: Vec<Vec<u8>>,
        parents: &BTreeMap<[u8; 32], usize>,
    ) -> Vec<Vec<u8>> {
        let Some(root) = self.graph.genesis.map(|i| self.records[i].signer) else {
            return Vec::new();
        };
        loop {
            let Some(&index) = parents.get(&signer) else {
                return Vec::new();
            };
            if out.len() >= self.limits.credentials {
                return Vec::new();
            }
            let r = &self.records[index];
            out.push(r.envelope.clone());
            if signer == root {
                return out;
            }
            signer = r.signer;
        }
    }
    /// Returns the shortest owner chain for an admitted device.
    pub fn credentials(&self, noise: &[u8; 32], now: i64) -> Vec<Vec<u8>> {
        if self.admit(noise, now).is_none() {
            return Vec::new();
        }
        let Some(a) = self.admitted.get(noise) else {
            return Vec::new();
        };
        let record = &self.records[a.record];
        if self.limits.credentials == 0 {
            return Vec::new();
        }
        let out = vec![record.envelope.clone()];
        if a.role == Role::Owner && record.signer == key(&record.payload.subject_signing_key) {
            return out;
        }
        let (depth, parents) = self.parents();
        let Some(&d) = depth.get(&record.signer) else {
            return Vec::new();
        };
        if d > self.limits.owner_depth || a.role == Role::Owner && d + 1 > self.limits.owner_depth {
            return Vec::new();
        }
        self.chain(record.signer, out, &parents)
    }
    /// Returns the network name record and its owner chain.
    pub fn name_credentials(&self) -> Vec<Vec<u8>> {
        let Some(record) = self
            .records
            .iter()
            .filter(|r| r.payload.kind == 6 && self.graph.active.contains(&r.signer))
            .max_by_key(|r| (r.payload.seq, r.signer))
        else {
            return Vec::new();
        };
        let (depth, parents) = self.parents();
        if depth
            .get(&record.signer)
            .is_none_or(|d| *d > self.limits.owner_depth)
        {
            return Vec::new();
        }
        if self.limits.credentials == 0 {
            return Vec::new();
        }
        self.chain(record.signer, vec![record.envelope.clone()], &parents)
    }
    /// Finds the current owner or unexpired member represented by a signing key.
    pub fn statement_signer(
        &self,
        signing: &[u8; 32],
        now: i64,
    ) -> Result<Signatory, crate::statement::Error> {
        use crate::statement::Error;
        let mut members = Vec::new();
        let mut owner = None;
        for (noise, a) in &self.admitted {
            let r = &self.records[a.record];
            if r.payload.subject_signing_key.as_ref() != signing {
                continue;
            }
            let who = Signatory {
                role: a.role,
                noise: *noise,
                name: a.name.clone(),
                node: if a.role == Role::Owner {
                    node(&r.payload.node_id)
                } else {
                    [0; 16]
                },
            };
            match a.role {
                Role::Member if fresh(r.payload.expires_ms, now, self.limits.member_grace_ms) => {
                    members.push((who, r.payload.expires_ms))
                }
                Role::Owner => owner = Some(who),
                _ => {}
            }
        }
        if members.len() > 1 || members.len() == 1 && self.graph.ever.contains(signing) {
            return Err(Error::Conflict);
        }
        if let Some(who) = owner {
            return Ok(who);
        }
        if let Some((who, expires)) = members.pop()
            && fresh(expires, now, 0)
        {
            return Ok(who);
        }
        Err(Error::NotSigner)
    }
    /// Verifies a statement and returns its current admitted signer.
    pub fn verify_statement(
        &self,
        statement: &crate::statement::Statement,
        purpose: &str,
        now: i64,
    ) -> Result<Signatory, crate::statement::Error> {
        statement.check(&self.network, purpose, &self.domain)?;
        self.statement_signer(&statement.signer, now)
    }
    /// Returns the credential chain for an admitted statement signer.
    pub fn signer_proof(&self, signing: &[u8; 32], now: i64) -> Vec<Vec<u8>> {
        self.statement_signer(signing, now)
            .map_or_else(|_| Vec::new(), |who| self.credentials(&who.noise, now))
    }
}
/// Verifies a statement against a roster reconstructed from a bounded proof.
pub fn verify_statement_proof(
    network: [u8; 32],
    domain: &str,
    statement: &crate::statement::Statement,
    purpose: &str,
    proof: &[Vec<u8>],
    now: i64,
) -> Result<Signatory, crate::statement::Error> {
    use crate::statement::Error;
    statement.check(&network, purpose, domain)?;
    if proof.is_empty()
        || proof.len() > MAX_CREDENTIALS
        || proof
            .iter()
            .any(|e| !(98..=record::MAX_ENVELOPE_SIZE).contains(&e.len()))
    {
        return Err(Error::Proof);
    }
    let mut state = State::new(network, domain).map_err(|_| Error::Domain)?;
    let result = state.apply(proof, now).map_err(|_| Error::Proof)?;
    if result.results.iter().any(|r| !r.accepted) {
        return Err(Error::Proof);
    }
    state.statement_signer(&statement.signer, now)
}

/// Maximum total bytes in a persisted roster.
pub const MAX_ROSTER_SIZE: usize = 3 << 20;
/// Rank of an owner grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rank {
    /// Grant sequence.
    pub seq: u64,
    /// Record ID breaks sequence ties.
    pub id: [u8; 32],
}
impl State {
    /// Restores a stored roster in one merge, dropping expired member records.
    pub fn restore(
        network: [u8; 32],
        domain: &str,
        envelopes: &[Vec<u8>],
        now: i64,
    ) -> Result<(Self, ApplyResult), RestoreError> {
        Self::restore_inner(network, domain, envelopes, now, false, Limits::default())
    }
    /// Restores a stored revocation roster.
    pub fn restore_revocations(
        network: [u8; 32],
        domain: &str,
        envelopes: &[Vec<u8>],
        now: i64,
    ) -> Result<(Self, ApplyResult), RestoreError> {
        Self::restore_inner(network, domain, envelopes, now, true, Limits::default())
    }
    /// Restores a stored roster with caller-selected bounds.
    pub fn restore_with_limits(
        network: [u8; 32],
        domain: &str,
        envelopes: &[Vec<u8>],
        now: i64,
        limits: Limits,
    ) -> Result<(Self, ApplyResult), RestoreError> {
        Self::restore_inner(network, domain, envelopes, now, false, limits)
    }
    fn restore_inner(
        network: [u8; 32],
        domain: &str,
        envelopes: &[Vec<u8>],
        now: i64,
        only: bool,
        limits: Limits,
    ) -> Result<(Self, ApplyResult), RestoreError> {
        if envelopes
            .iter()
            .try_fold(0usize, |n, e| n.checked_add(e.len()))
            .is_none_or(|n| n > MAX_ROSTER_SIZE)
        {
            return Err(RestoreError::Refused {
                code: "limit",
                result: ApplyResult::default(),
            });
        }
        let mut state =
            State::with_limits(network, domain, limits).map_err(|e| RestoreError::Refused {
                code: e.code(),
                result: ApplyResult::default(),
            })?;
        let result = state
            .apply_inner(envelopes, now, limits.records, only)
            .map_err(|e| RestoreError::Refused {
                code: e.code(),
                result: e.result().clone(),
            })?;
        for input in &result.results {
            if !input.accepted
                && let Some(code) = input.code
                && code != "expired"
            {
                return Err(RestoreError::Refused {
                    code,
                    result: result.clone(),
                });
            }
        }
        Ok((state, result))
    }
    /// Returns the signing key and rank of an admitted owner grant.
    pub fn owner_rank(&self, noise: &[u8; 32]) -> Option<([u8; 32], Rank)> {
        let a = self.admitted.get(noise)?;
        if a.role != Role::Owner {
            return None;
        }
        let r = &self.records[a.record];
        Some((
            key(&r.payload.subject_signing_key),
            Rank {
                seq: r.payload.seq,
                id: r.id,
            },
        ))
    }
    /// Returns owner grants, removals, and revocations ordered for propagation.
    pub fn revocations(&self) -> Vec<Vec<u8>> {
        let mut depth = BTreeMap::new();
        if let Some(genesis) = self.graph.genesis {
            let root = self.records[genesis].signer;
            depth.insert(root, 0usize);
            let mut queue = VecDeque::new();
            queue.push_back(root);
            while let Some(signer) = queue.pop_front() {
                let next_depth = depth[&signer] + 1;
                for r in self
                    .records
                    .iter()
                    .filter(|r| r.payload.kind == 3 && r.signer == signer)
                {
                    let subject = key(&r.payload.subject_signing_key);
                    if let std::collections::btree_map::Entry::Vacant(entry) = depth.entry(subject)
                    {
                        entry.insert(next_depth);
                        queue.push_back(subject);
                    }
                }
            }
        }
        let mut records: Vec<_> = self
            .records
            .iter()
            .filter(|r| [2, 3, 4].contains(&r.payload.kind))
            .collect();
        records.sort_by_key(|r| match r.payload.kind {
            3 => *depth.get(&r.signer).unwrap_or(&MAX_OWNERS),
            4 => MAX_OWNERS + 1,
            _ => MAX_OWNERS + 2,
        });
        records.into_iter().map(|r| r.envelope.clone()).collect()
    }
    /// Whether the roster contains only the given genesis node's initial records.
    pub fn pristine(&self, signing: &[u8; 32], noise: &[u8; 32]) -> bool {
        if network_id(signing, &self.domain).ok() != Some(self.network) {
            return false;
        }
        self.records.iter().all(|r| {
            r.signer == *signing
                && match r.payload.kind {
                    3 => {
                        key(&r.payload.subject_signing_key) == *signing
                            && key(&r.payload.subject_noise_key) == *noise
                    }
                    5 | 6 => true,
                    _ => false,
                }
        })
    }
    /// Returns effective grants that would lose standing after removing an owner.
    pub fn removal_grants(
        &self,
        signer: &[u8; 32],
        target: &[u8; 32],
        now: i64,
    ) -> Result<Vec<crate::proto::v1::RecordPayload>, RemovalError> {
        if signer == target {
            return Err(RemovalError::SelfRemoval);
        }
        if network_id(target, &self.domain).ok() == Some(self.network) {
            return Err(RemovalError::Genesis);
        }
        if !self.graph.active.contains(target) {
            return Err(RemovalError::UnknownOwner);
        }
        if !self.graph.active.contains(signer) {
            return Err(RemovalError::NotOwner);
        }
        let Some(root) = self.graph.genesis.map(|i| self.records[i].signer) else {
            return Err(RemovalError::NotOwner);
        };
        let mut excluded = self.graph.removed.clone();
        excluded.insert(*target);
        let active = closure(&self.records, root, &excluded);
        if !active.contains(signer) {
            return Err(RemovalError::Dependent);
        }
        let mut grants = Vec::new();
        for member in self.members(now) {
            if let Some(a) = self.admitted.get(&member.noise_key)
                && !active.contains(&self.records[a.record].signer)
            {
                grants.push(self.records[a.record].payload.clone());
            }
        }
        for owner in &self.owners {
            if owner.signing_key == *target || active.contains(&owner.signing_key) {
                continue;
            }
            if let Some(r) = self
                .records
                .iter()
                .filter(|r| {
                    r.payload.kind == 3
                        && key(&r.payload.subject_signing_key) == owner.signing_key
                        && self.graph.active.contains(&r.signer)
                })
                .max_by_key(|r| (r.payload.seq, r.id))
            {
                grants.push(r.payload.clone());
            }
        }
        Ok(grants)
    }
}
/// Owner removal refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RemovalError {
    /// Cannot remove oneself.
    #[error("cannot remove this node")]
    SelfRemoval,
    /// Genesis is permanent.
    #[error("cannot remove genesis")]
    Genesis,
    /// Target is not active.
    #[error("unknown owner")]
    UnknownOwner,
    /// Signer is not active.
    #[error("this node is not an owner")]
    NotOwner,
    /// Signer's chain depends on the target.
    #[error("signer's chain goes through that owner")]
    Dependent,
}

impl State {
    /// Checks a Noise public key's admission at a clock time.
    pub fn admit_key(&self, noise: &x25519_dalek::PublicKey, now: i64) -> Option<(Role, &str)> {
        self.admit(noise.as_bytes(), now)
    }
    /// Returns credentials for an admitted Noise public key.
    pub fn credentials_key(&self, noise: &x25519_dalek::PublicKey, now: i64) -> Vec<Vec<u8>> {
        self.credentials(noise.as_bytes(), now)
    }
    /// Finds the admitted device represented by an Ed25519 public key.
    pub fn statement_signer_key(
        &self,
        signing: &ed25519_dalek::VerifyingKey,
        now: i64,
    ) -> Result<Signatory, crate::statement::Error> {
        self.statement_signer(signing.as_bytes(), now)
    }
}

impl State {
    /// Returns name-chain records not already included in a device's credentials.
    pub fn name_proof(&self, noise: &[u8; 32], now: i64, max_records: usize) -> Vec<Vec<u8>> {
        let have = self.credentials(noise, now);
        if have.is_empty() {
            return Vec::new();
        }
        let out: Vec<_> = self
            .name_credentials()
            .into_iter()
            .filter(|r| !have.contains(r))
            .collect();
        if out.len() > max_records {
            Vec::new()
        } else {
            out
        }
    }
}

impl State {
    /// Network ID to which records are bound.
    pub fn network_id(&self) -> [u8; 32] {
        self.network
    }
    /// Signature domain to which records are bound.
    pub fn domain(&self) -> &str {
        &self.domain
    }
}
