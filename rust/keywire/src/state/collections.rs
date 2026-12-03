//! Collection declarations and bounded name resolution.
use super::{
    config::Access,
    limits::{self, Limits, SharedLimits},
    shared::valid_name,
    store::{Page, StoreError},
};
use crate::{identity::Key, network::Peer};
use std::{collections::BTreeMap, sync::Arc};

/// How a collection is replicated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// An owner serves the authoritative rows.
    Owned,
    /// Every permitted participant holds a replica.
    Shared,
}
/// Where an owned collection is stored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Storage {
    /// Rows persist in the configured store.
    #[default]
    Persistent,
    /// Rows exist only for the lifetime of the State.
    Live,
}
/// Which admitted devices replicate a shared collection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Participants {
    /// Owners only.
    #[default]
    Owners,
    /// Owners and admitted members.
    Admitted,
}
/// A peer-specific row view failure.
#[derive(Debug, thiserror::Error)]
pub enum ViewError {
    /// A source or storage operation failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The source explicitly refused the peer.
    #[error("view rejected: {code}: {message}")]
    Rejected {
        /// Machine-readable refusal code.
        code: String,
        /// Human-readable explanation.
        message: String,
    },
}
/// A peer-specific source for owned collection pages.
pub trait RowView: Send + Sync {
    /// Return one bounded, version-ordered page for a peer.
    fn view_rows(
        &self,
        peer: &Peer,
        collection: &str,
        after: u64,
        limit: usize,
        max_bytes: usize,
    ) -> Result<Page, ViewError>;
}
/// Decides whether a writer may write a shared row identifier.
pub type Allow = Arc<dyn Fn(Key, &str) -> bool + Send + Sync>;

/// A collection declaration. Prefix declarations apply only to owned collections.
#[derive(Clone)]
pub struct Collection {
    /// Exact name or owned collection prefix.
    pub name: String,
    /// Whether the name is an owned prefix, rather than an exact name.
    pub prefix: bool,
    /// Replication mode.
    pub mode: Mode,
    /// Owned collection storage.
    pub storage: Storage,
    /// Owned collection access; shared collections require an empty mask.
    pub access: Access,
    /// Optional peer-specific owned row source.
    pub view: Option<Arc<dyn RowView>>,
    /// Number of owned tombstones retained; zero takes the default.
    pub tombstones: u64,
    /// Shared collection participants.
    pub participants: Participants,
    /// Shared collection limits; owned collections require zero values.
    pub shared: SharedLimits,
    /// Optional shared writer authorization.
    pub allow: Option<Allow>,
    /// Enable compression for this collection's outbound rows.
    pub compress: bool,
}
impl std::fmt::Debug for Collection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Collection")
            .field("name", &self.name)
            .field("prefix", &self.prefix)
            .field("mode", &self.mode)
            .field("storage", &self.storage)
            .field("access", &self.access)
            .field("view", &self.view.is_some())
            .field("tombstones", &self.tombstones)
            .field("participants", &self.participants)
            .field("shared", &self.shared)
            .field("allow", &self.allow.is_some())
            .field("compress", &self.compress)
            .finish()
    }
}
impl Collection {
    /// Construct an exact owned collection declaration.
    pub fn owned(name: impl Into<String>, access: Access) -> Self {
        Self {
            name: name.into(),
            prefix: false,
            mode: Mode::Owned,
            storage: Storage::Persistent,
            access,
            view: None,
            tombstones: 0,
            participants: Participants::Owners,
            shared: SharedLimits::default(),
            allow: None,
            compress: false,
        }
    }
    /// Construct an exact shared collection declaration.
    pub fn shared(name: impl Into<String>) -> Self {
        let mut c = Self::owned(name, Access::default());
        c.mode = Mode::Shared;
        c
    }
}
/// A collection declaration refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Invalid State or shared collection limits.
    #[error(transparent)]
    Limits(#[from] limits::Error),
    /// A name is empty, too long, or contains a control character.
    #[error("invalid collection name")]
    Name,
    /// An owned collection's access mask is invalid.
    #[error("invalid collection access")]
    Access,
    /// Collection settings are incompatible with its mode.
    #[error("incompatible collection options")]
    Options,
    /// A tombstone limit is outside its supported range.
    #[error("invalid tombstone limit")]
    Tombstones,
    /// An exact name or prefix was declared twice.
    #[error("duplicate collection declaration")]
    Duplicate,
    /// A shared name is covered by an owned prefix.
    #[error("shared collection matches owned prefix")]
    SharedPrefix,
    /// Too many shared collections or declarations.
    #[error("too many collection declarations")]
    Full,
}
/// Validated collection declarations, with exact and longest-prefix lookup.
#[derive(Debug)]
pub struct Declarations {
    limits: Limits,
    exact: BTreeMap<String, Collection>,
    prefixes: Vec<Collection>,
    shared: Vec<String>,
}
impl Declarations {
    /// Validate declarations. `max_declarations` bounds their total number.
    pub fn new(
        collections: Vec<Collection>,
        limits: Limits,
        max_declarations: usize,
    ) -> Result<Self, Error> {
        let limits = limits.with_defaults()?;
        if max_declarations == 0 || collections.len() > max_declarations {
            return Err(Error::Full);
        }
        let mut exact = BTreeMap::new();
        let mut prefixes: Vec<Collection> = Vec::new();
        let mut shared = Vec::new();
        for mut c in collections {
            if !(c.prefix && c.name.is_empty()) && !valid_name(&c.name, limits.max_name as usize) {
                return Err(Error::Name);
            }
            match c.mode {
                Mode::Owned => {
                    if c.participants != Participants::Owners
                        || c.shared != SharedLimits::default()
                        || c.allow.is_some()
                    {
                        return Err(Error::Options);
                    }
                    c.access.validate(true).map_err(|_| Error::Access)?;
                    if c.access == Access::NO_PEERS && c.view.is_some() {
                        return Err(Error::Options);
                    }
                    if c.tombstones == 0 {
                        c.tombstones = 10_000;
                    }
                    if c.tombstones > u32::MAX as u64 {
                        return Err(Error::Tombstones);
                    }
                }
                Mode::Shared => {
                    if c.prefix
                        || c.storage != Storage::Persistent
                        || c.access.bits() != 0
                        || c.view.is_some()
                        || c.tombstones != 0
                    {
                        return Err(Error::Options);
                    }
                    c.shared = c.shared.with_defaults(limits)?;
                }
            }
            if c.prefix {
                if prefixes.iter().any(|p| p.name == c.name) {
                    return Err(Error::Duplicate);
                }
                prefixes.push(c);
            } else {
                if exact.contains_key(&c.name) {
                    return Err(Error::Duplicate);
                }
                if c.mode == Mode::Shared {
                    if shared.len() as u64 >= limits.max_collections {
                        return Err(Error::Full);
                    }
                    shared.push(c.name.clone());
                }
                exact.insert(c.name.clone(), c);
            }
        }
        shared.sort();
        prefixes.sort_by_key(|c| std::cmp::Reverse(c.name.len()));
        if shared
            .iter()
            .any(|name| prefixes.iter().any(|p| name.starts_with(&p.name)))
        {
            return Err(Error::SharedPrefix);
        }
        Ok(Self {
            limits,
            exact,
            prefixes,
            shared,
        })
    }
    /// Find an exact declaration or the longest matching owned prefix.
    pub fn get(&self, name: &str) -> Option<&Collection> {
        if !valid_name(name, self.limits.max_name as usize) {
            return None;
        }
        self.exact
            .get(name)
            .or_else(|| self.prefixes.iter().find(|p| name.starts_with(&p.name)))
    }
    /// Shared collection names in ascending order.
    pub fn shared_names(&self) -> &[String] {
        &self.shared
    }
    pub(super) fn serves_guests(&self) -> bool {
        self.exact
            .values()
            .chain(self.prefixes.iter())
            .any(|collection| {
                collection.mode == Mode::Owned && collection.access.contains(Access::GUESTS)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn build(cols: Vec<Collection>) -> Result<Declarations, Error> {
        Declarations::new(cols, Limits::default(), 10)
    }
    #[test]
    fn exact_prefix_and_defaults() {
        let mut root = Collection::owned("", Access::MEMBERS);
        root.prefix = true;
        let mut sub = Collection::owned("a/", Access::NODES);
        sub.prefix = true;
        let exact = Collection::owned("a/x", Access::GUESTS);
        let d = build(vec![root, sub, exact]).unwrap();
        assert_eq!(d.get("a/x").unwrap().access, Access::GUESTS);
        assert_eq!(d.get("a/y").unwrap().access, Access::NODES);
        assert_eq!(d.get("z").unwrap().access, Access::MEMBERS);
        assert_eq!(d.get("z").unwrap().tombstones, 10_000);
        assert!(d.get("").is_none());
    }
    #[test]
    fn rejects_duplicates_conflicts_and_mode_options() {
        let owned = Collection::owned("a", Access::MEMBERS);
        assert!(matches!(
            build(vec![owned.clone(), owned.clone()]),
            Err(Error::Duplicate)
        ));
        let mut prefix = Collection::owned("a/", Access::MEMBERS);
        prefix.prefix = true;
        assert!(matches!(
            build(vec![prefix.clone(), Collection::shared("a/b")]),
            Err(Error::SharedPrefix)
        ));
        let mut bad = Collection::shared("b");
        bad.prefix = true;
        assert!(matches!(build(vec![bad]), Err(Error::Options)));
        let mut bad = owned.clone();
        bad.shared.max_id = 1;
        assert!(matches!(build(vec![bad]), Err(Error::Options)));
        let mut bad = Collection::shared("b");
        bad.access = Access::MEMBERS;
        assert!(matches!(build(vec![bad]), Err(Error::Options)));
        let mut bad = owned;
        bad.tombstones = u32::MAX as u64 + 1;
        assert!(matches!(build(vec![bad]), Err(Error::Tombstones)));
    }
    #[test]
    fn bounds_and_shared_defaults() {
        let d = build(vec![Collection::shared("z"), Collection::shared("a")]).unwrap();
        assert_eq!(d.shared_names(), &["a", "z"]);
        assert_eq!(d.get("a").unwrap().shared.max_id, 128);
        assert!(matches!(
            Declarations::new(
                vec![Collection::shared("a"), Collection::shared("b")],
                Limits {
                    max_collections: 1,
                    ..Default::default()
                },
                2
            ),
            Err(Error::Full)
        ));
        assert!(matches!(
            Declarations::new(vec![Collection::shared("a")], Limits::default(), 0),
            Err(Error::Full)
        ));
    }

    #[test]
    fn a_view_requires_peer_access() {
        struct View;
        impl RowView for View {
            fn view_rows(
                &self,
                _: &Peer,
                _: &str,
                _: u64,
                _: usize,
                _: usize,
            ) -> Result<Page, ViewError> {
                Ok(Page {
                    epoch: [0; 16],
                    floor: 0,
                    head: 0,
                    rows: vec![],
                    more: false,
                })
            }
        }
        let mut declaration = Collection::owned("items", Access::NO_PEERS);
        declaration.view = Some(Arc::new(View));
        assert!(matches!(
            build(vec![declaration.clone()]),
            Err(Error::Options)
        ));
        declaration.access = Access::MEMBERS;
        assert!(build(vec![declaration]).is_ok());
        let mut shared = Collection::shared("shared");
        shared.view = Some(Arc::new(View));
        assert!(matches!(build(vec![shared]), Err(Error::Options)));
        let mut shared = Collection::shared("shared");
        shared.shared.max_id = 300;
        assert!(build(vec![shared]).is_err());
    }
}
