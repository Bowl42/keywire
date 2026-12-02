//! Bounded State route registration and lookup.
use super::{config::Access, shared::valid_name};
use std::collections::BTreeMap;

/// A route registration refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Registration has been frozen.
    #[error("state registrations are frozen")]
    Frozen,
    /// The route name is invalid.
    #[error("invalid state route name")]
    Name,
    /// The route's access mask is invalid.
    #[error("invalid state route access")]
    Access,
    /// A route with this name already exists in this table.
    #[error("state route already registered")]
    Duplicate,
    /// The table has reached its configured capacity.
    #[error("state registration table full")]
    Full,
    /// The configured limits are zero.
    #[error("invalid state registration limits")]
    Limits,
}

/// A registered handler and the roles allowed to reach it.
#[derive(Debug)]
pub struct Route<T> {
    /// Roles allowed to use this route.
    pub access: Access,
    /// Application-provided handler or source.
    pub handler: T,
}

/// A bounded namespace of exact or prefix routes.
///
/// Each kind of State route has its own namespace. Prefix tables select the
/// longest matching prefix; an empty prefix is permitted as a catch-all.
#[derive(Debug)]
pub struct Table<T> {
    max_name: usize,
    max_routes: usize,
    prefix: bool,
    frozen: bool,
    guests: bool,
    routes: BTreeMap<String, Route<T>>,
}
impl<T> Table<T> {
    /// Create a table with caller-supplied name and route bounds.
    pub fn new(max_name: usize, max_routes: usize, prefix: bool) -> Result<Self, Error> {
        if max_name == 0 || max_routes == 0 {
            return Err(Error::Limits);
        }
        Ok(Self {
            max_name,
            max_routes,
            prefix,
            frozen: false,
            guests: false,
            routes: BTreeMap::new(),
        })
    }
    /// Register a route before freezing the table.
    pub fn insert(&mut self, name: &str, access: Access, handler: T) -> Result<(), Error> {
        if self.frozen {
            return Err(Error::Frozen);
        }
        if !(self.prefix && name.is_empty()) && !valid_name(name, self.max_name) {
            return Err(Error::Name);
        }
        access.validate(false).map_err(|_| Error::Access)?;
        if self.routes.contains_key(name) {
            return Err(Error::Duplicate);
        }
        if self.routes.len() >= self.max_routes {
            return Err(Error::Full);
        }
        self.guests |= access.contains(Access::GUESTS);
        self.routes
            .insert(name.to_owned(), Route { access, handler });
        Ok(())
    }
    /// Stop registration and return whether any route permits guests.
    pub fn freeze(&mut self) -> bool {
        self.frozen = true;
        self.guests
    }
    /// Look up a route by exact name or longest matching prefix.
    pub fn get(&self, name: &str) -> Option<&Route<T>> {
        if self.prefix {
            self.routes
                .iter()
                .filter(|(prefix, _)| name.starts_with(prefix.as_str()))
                .max_by_key(|(prefix, _)| prefix.len())
                .map(|(_, route)| route)
        } else {
            self.routes.get(name)
        }
    }
    /// Number of routes in the table.
    pub fn len(&self) -> usize {
        self.routes.len()
    }
    /// Whether the table contains no routes.
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_names_access_and_freeze() {
        let mut table = Table::new(8, 2, false).unwrap();
        assert_eq!(table.insert("", Access::MEMBERS, 0), Err(Error::Name));
        assert_eq!(table.insert("bad\n", Access::MEMBERS, 0), Err(Error::Name));
        assert_eq!(table.insert("a", Access::NO_PEERS, 0), Err(Error::Access));
        table.insert("a", Access::MEMBERS, 1).unwrap();
        assert_eq!(table.insert("a", Access::MEMBERS, 0), Err(Error::Duplicate));
        table
            .insert("b", Access::GUESTS | Access::NODES, 2)
            .unwrap();
        assert_eq!(table.insert("c", Access::NODES, 3), Err(Error::Full));
        assert_eq!(table.get("a").unwrap().handler, 1);
        assert!(table.get("aa").is_none());
        assert!(table.freeze());
        assert!(table.freeze());
        assert_eq!(
            table.insert("bad\n", Access::MEMBERS, 0),
            Err(Error::Frozen)
        );
    }
    #[test]
    fn prefix_chooses_longest_and_accepts_empty() {
        let mut table = Table::new(12, 3, true).unwrap();
        table.insert("", Access::MEMBERS, 1).unwrap();
        table.insert("a", Access::NODES, 2).unwrap();
        table.insert("ab", Access::NODES, 3).unwrap();
        assert_eq!(table.get("abc").unwrap().handler, 3);
        assert_eq!(table.get("ax").unwrap().handler, 2);
        assert_eq!(table.get("x").unwrap().handler, 1);
        assert!(!table.freeze());
    }
    #[test]
    fn capacity_and_names_are_checked_before_copying() {
        assert!(matches!(Table::<()>::new(0, 1, false), Err(Error::Limits)));
        assert!(matches!(Table::<()>::new(1, 0, false), Err(Error::Limits)));
        let mut table = Table::new(2, 1, false).unwrap();
        assert_eq!(table.insert("éa", Access::MEMBERS, ()), Err(Error::Name));
        table.insert("é", Access::MEMBERS, ()).unwrap();
        assert_eq!(table.len(), 1);
        assert!(!table.is_empty());
    }
}
