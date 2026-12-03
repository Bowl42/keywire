use keywire::{
    guest::{GuestRosterStore, StoreError},
    nodekit::store::{GuestRosterDir, MAX_ROSTER_FILE, RosterFile},
    roster::store::RosterStore,
};
use std::{fs, path::PathBuf};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let name: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("keywire-nodekit-{name}"));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn roster_file_strict_round_trip() {
    let dir = Temp::new();
    let path = dir.0.join("roster.json");
    let store = RosterFile::new(&path);
    assert!(store.load().unwrap().is_empty());
    store.save(&[]).unwrap();
    assert_eq!(fs::read(&path).unwrap(), br#"{"version":1,"records":[]}"#);
    let records = vec![vec![1, 2, 3], vec![4]];
    store.save(&records).unwrap();
    assert_eq!(store.load().unwrap(), records);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    for data in [
        br#" {"version":1,"records":[]}"#.as_slice(),
        br#"{"version":2,"records":[]}"#,
        br#"{"version":1,"records":null}"#,
        br#"{"version":1,"records":[],"x":1}"#,
        br#"{"version":1,"records":["AB=="]}"#,
    ] {
        fs::write(&path, data).unwrap();
        assert!(store.load().is_err());
    }
    fs::write(&path, br#"{"version":1,"records":[null,""]}"#).unwrap();
    assert_eq!(
        store.load().unwrap(),
        vec![Vec::<u8>::new(), Vec::<u8>::new()]
    );
    let file = fs::File::create(&path).unwrap();
    file.set_len((MAX_ROSTER_FILE + 1) as u64).unwrap();
    assert!(store.load().is_err());
}

#[cfg(windows)]
#[test]
fn identity_file_is_created_with_a_protected_owner_acl() {
    use keywire::{
        identity::Domain,
        nodekit::identity::{Identity, IdentityFile, IdentityStore},
    };
    use windows_permissions::{
        LocalBox, Sid,
        constants::{SeObjectType, SecurityInformation},
        utilities, wrappers,
    };

    let dir = Temp::new();
    let path = dir.0.join("identity.json");
    let store = IdentityFile::new(&path);
    store
        .save(&Identity::generate(&Domain::default()).unwrap())
        .unwrap();
    let file = fs::File::open(&path).unwrap();
    let descriptor = wrappers::GetSecurityInfo(
        &file,
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl,
    )
    .unwrap();
    let sddl = wrappers::ConvertSecurityDescriptorToStringSecurityDescriptor(
        &descriptor,
        SecurityInformation::Dacl,
    )
    .unwrap();
    let text = sddl.to_str().unwrap();
    assert!(text.starts_with("D:P"), "{text}");
    let user = utilities::current_process_sid().unwrap();
    let system: LocalBox<Sid> = "S-1-5-18".parse().unwrap();
    let admins: LocalBox<Sid> = "S-1-5-32-544".parse().unwrap();
    let entries: Vec<_> = text.split('(').skip(1).collect();
    assert_eq!(entries.len(), 3, "{text}");
    for entry in entries {
        let entry = entry.strip_suffix(')').unwrap();
        let fields: Vec<_> = entry.split(';').collect();
        assert_eq!(fields.len(), 6);
        assert_eq!(fields[0], "A");
        let sid: LocalBox<Sid> = fields[5].parse().unwrap();
        assert!(
            *sid == *user || *sid == *system || *sid == *admins,
            "{text}"
        );
    }
    assert!(store.load().unwrap().is_some());
}

#[test]
fn guest_store_round_trip_and_fail_closed() {
    let dir = Temp::new();
    let store = GuestRosterDir::new(&dir.0);
    let a = [1; 32];
    let b = [2; 32];
    assert!(store.networks().unwrap().is_empty());
    assert!(matches!(store.load(a), Err(StoreError::Missing)));
    store.save(a, &[vec![7; 142]]).unwrap();
    store.save(b, &[]).unwrap();
    assert_eq!(GuestRosterDir::new(&dir.0).networks().unwrap(), [a, b]);
    assert_eq!(store.load(a).unwrap(), [vec![7; 142]]);
    assert!(store.load(b).unwrap().is_empty());
    store.delete(a).unwrap();
    store.delete(a).unwrap();
    assert!(matches!(store.load(a), Err(StoreError::Missing)));
    let leftover = format!("{}.json.123", "03".repeat(32));
    fs::write(dir.0.join(leftover), b"partial").unwrap();
    assert_eq!(store.networks().unwrap(), [b]);
    for stray in [
        "notes.txt".to_string(),
        format!("{}.json", "0A".repeat(32)),
        format!("{}.json", "04".repeat(31)),
        format!("{}.json.", "04".repeat(32)),
    ] {
        let path = dir.0.join(stray);
        fs::write(&path, b"{}").unwrap();
        assert!(store.networks().is_err());
        fs::remove_file(path).unwrap();
    }
    let path = dir.0.join(format!("{}.json", "02".repeat(32)));
    for invalid in [
        br#"{"version":2,"records":[]}"#.as_slice(),
        br#"{"version":1}"#,
        br#"{"version":1,"records":[],"x":1}"#,
        br#" {"version":1,"records":[]}"#,
    ] {
        fs::write(&path, invalid).unwrap();
        assert!(store.load(b).is_err());
    }
    assert!(store.save(b, &vec![vec![]; 2049]).is_err());
    assert!(
        GuestRosterDir::new(dir.0.join("missing"))
            .networks()
            .is_err()
    );
}

#[test]
fn guest_store_only_lists_regular_roster_files_and_ignores_save_leftovers() {
    let dir = Temp::new();
    let store = GuestRosterDir::new(&dir.0);
    let id = [9; 32];
    store.save(id, &[]).unwrap();

    let directory = dir.0.join(format!("{}.json", "04".repeat(32)));
    fs::create_dir(&directory).unwrap();
    assert!(store.networks().is_err());
    fs::remove_dir(&directory).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link = dir.0.join(format!("{}.json", "05".repeat(32)));
        symlink(dir.0.join(format!("{}.json", "09".repeat(32))), &link).unwrap();
        assert!(store.networks().is_err());
        fs::remove_file(link).unwrap();
    }

    // Go ignores interrupted-save names regardless of their entry type.
    let leftover = dir.0.join(format!("{}.json.partial", "06".repeat(32)));
    fs::create_dir(&leftover).unwrap();
    assert_eq!(store.networks().unwrap(), [id]);
    fs::remove_dir(leftover).unwrap();
    assert_eq!(store.networks().unwrap(), [id]);
}

#[test]
fn tracked_guest_roster_fails_closed_when_its_file_is_lost() {
    use keywire::{guest::rosters::GuestRosters, identity::Domain};
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/guest/revocations.json"
    ))
    .unwrap();
    let case = vectors["merges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "a revoke of the device")
        .unwrap();
    let network: [u8; 32] = hex::decode(case["network"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let records: Vec<Vec<u8>> = case["guest_roster"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| hex::decode(value.as_str().unwrap()).unwrap())
        .collect();
    let dir = Temp::new();
    let store = GuestRosterDir::new(&dir.0);
    store.save(network, &records).unwrap();
    let mut rosters = GuestRosters::new(store.clone(), [0; 32], Domain::default(), 1).unwrap();
    let message = hex::decode(case["message"].as_str().unwrap()).unwrap();
    let mut frame = (message.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&message);
    let now = case["now_ms"].as_i64().unwrap();
    assert!(rosters.apply_frame(network, &frame, now).unwrap().0);
    let path = dir.0.join(format!("{}.json", hex::encode(network)));
    fs::remove_file(path).unwrap();
    assert_eq!(
        rosters.snapshot(network, now).unwrap_err().code(),
        Some("load")
    );
    assert_eq!(rosters.networks(), [network]);
}

#[test]
fn identity_and_relay_file_round_trip_and_refusals() {
    use keywire::{
        identity::Domain,
        nodekit::{
            identity::{Identity, IdentityFile, IdentityStore},
            relays::{RelayFile, Relays},
        },
    };
    use std::sync::Arc;
    let dir = Temp::new();
    let path = dir.0.join("identity.json");
    let store = IdentityFile::new(&path);
    assert!(store.load().unwrap().is_none());
    let id = Identity::generate(&Domain::default()).unwrap();
    assert!(id.genesis(&Domain::default()));
    store.save(&id).unwrap();
    let restored = store.load().unwrap().unwrap();
    assert_eq!(restored.network, id.network);
    assert_eq!(restored.keypair.private(), id.keypair.private());
    assert_eq!(restored.keypair.public(), id.keypair.public());
    assert_eq!(restored.signer().public(), id.signer().public());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let original = fs::read(&path).unwrap();
    let mut extra = original.clone();
    extra.push(b'\n');
    let text = String::from_utf8(original.clone()).unwrap();
    let noise_start = text.find("\"noise\":\"").unwrap() + "\"noise\":\"".len();
    let mut upper = original.clone();
    upper[noise_start..noise_start + 64].make_ascii_uppercase();
    if upper == original {
        upper[noise_start] = b'A';
    }
    let mut unknown = original.clone();
    assert_eq!(unknown.pop(), Some(b'}'));
    unknown.extend_from_slice(b",\"x\":1}");
    let short_key = text
        .replacen("\"network\":\"", "\"network\":\"00", 1)
        .into_bytes();
    let wrong_version = text
        .replacen("\"version\":1", "\"version\":2", 1)
        .into_bytes();
    for bad in [
        extra,
        unknown,
        b"null".to_vec(),
        wrong_version,
        upper,
        short_key,
        b"x".to_vec(),
    ] {
        fs::write(&path, bad).unwrap();
        assert!(store.load().is_err());
    }
    let path = dir.0.join("relays.json");
    let relays = Relays::open(Arc::new(RelayFile::new(&path))).unwrap();
    assert!(relays.urls().unwrap().is_empty());
    let list = vec!["wss://relay.example/".into(), "wss://other.example".into()];
    relays.set(&list).unwrap();
    assert_eq!(
        Relays::open(Arc::new(RelayFile::new(&path)))
            .unwrap()
            .urls()
            .unwrap(),
        list
    );
    assert!(relays.set(&["https://relay.example".into()]).is_err());
    assert!(relays.set(&[list[0].clone(), list[0].clone()]).is_err());
    assert!(relays.set(&["wss://A.example".into()]).is_err());
    assert!(
        relays
            .set(&[
                "wss://a.example".into(),
                "wss://b.example".into(),
                "wss://c.example".into()
            ])
            .is_err()
    );
    assert_eq!(relays.urls().unwrap(), list);
    for bad in [
        br#"{"version":1,"urls":null}"#.as_slice(),
        br#"{"version":1}"#,
        br#"{"version":1,"urls":["wss://a.example","wss://a.example"]}"#,
    ] {
        fs::write(&path, bad).unwrap();
        assert!(Relays::open(Arc::new(RelayFile::new(&path))).is_err());
    }
}

#[test]
fn relay_change_callback_runs_only_after_successful_save() {
    use keywire::nodekit::relays::{RelayFile, Relays};
    use std::sync::{Arc, Mutex};
    let dir = Temp::new();
    let path = dir.0.join("relays.json");
    let calls = Arc::new(Mutex::new(Vec::new()));
    let target = calls.clone();
    let relays = Relays::open_with_callback(
        Arc::new(RelayFile::new(path)),
        Some(Arc::new(move |urls| {
            target.lock().unwrap().push(urls.to_vec())
        })),
    )
    .unwrap();
    let list = vec!["wss://relay.example".to_string()];
    relays.set(&list).unwrap();
    assert!(relays.set(&["https://invalid".into()]).is_err());
    assert_eq!(*calls.lock().unwrap(), vec![list]);
}

#[test]
fn relay_file_writes_bounded_raw_lists_and_refuses_them_on_load() {
    use keywire::nodekit::relays::{RelayFile, RelayStore};
    let dir = Temp::new();
    let path = dir.0.join("relays.json");
    let store = RelayFile::new(&path);
    let invalid = vec!["https://invalid.example".to_owned()];
    store.save(&invalid).unwrap();
    assert_eq!(
        fs::read(&path).unwrap(),
        br#"{"version":1,"urls":["https://invalid.example"]}"#
    );
    assert!(store.load().is_err());
    store.save(&["<&>\u{2028}\u{2029}".into()]).unwrap();
    assert_eq!(
        fs::read(&path).unwrap(),
        br#"{"version":1,"urls":["\u003c\u0026\u003e\u2028\u2029"]}"#
    );
    assert!(store.load().is_err());
    let before = fs::read(&path).unwrap();
    assert!(store.save(&["x".repeat(1025)]).is_err());
    assert!(store.save(&vec![String::new(); 513]).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn go_fuzz_file_seeds_round_trip_byte_for_byte() {
    use keywire::nodekit::{
        identity::{IdentityFile, IdentityStore},
        relays::{RelayFile, RelayStore},
    };

    let dir = Temp::new();
    let input = dir.0.join("input");
    let output = dir.0.join("output");
    let identity = format!(
        "{{\"version\":1,\"noise\":\"{}\",\"signing\":\"{}\",\"network\":\"{}\"}}",
        "a".repeat(64),
        "b".repeat(64),
        "c".repeat(64)
    );
    fs::write(&input, identity.as_bytes()).unwrap();
    let id = IdentityFile::new(&input).load().unwrap().unwrap();
    IdentityFile::new(&output).save(&id).unwrap();
    assert_eq!(fs::read(&input).unwrap(), fs::read(&output).unwrap());

    fs::write(&input, br#"{"version":1,"records":["AQID"]}"#).unwrap();
    let records = RosterFile::new(&input).load().unwrap();
    RosterFile::new(&output).save(&records).unwrap();
    assert_eq!(fs::read(&input).unwrap(), fs::read(&output).unwrap());

    fs::write(&input, br#"{"version":1,"urls":["wss://relay.example/"]}"#).unwrap();
    let urls = RelayFile::new(&input).load().unwrap();
    RelayFile::new(&output).save(&urls).unwrap();
    assert_eq!(fs::read(&input).unwrap(), fs::read(&output).unwrap());
}

#[test]
fn mutated_go_file_fuzz_seeds_only_accept_canonical_round_trips() {
    use keywire::nodekit::{
        identity::{IdentityFile, IdentityStore},
        relays::{RelayFile, RelayStore},
    };

    let dir = Temp::new();
    let input = dir.0.join("input");
    let output = dir.0.join("output");
    let identity = format!(
        "{{\"version\":1,\"noise\":\"{}\",\"signing\":\"{}\",\"network\":\"{}\"}}",
        "a".repeat(64),
        "b".repeat(64),
        "c".repeat(64)
    );
    let seeds: [&[u8]; 3] = [
        identity.as_bytes(),
        br#"{"version":1,"records":["AQID"]}"#,
        br#"{"version":1,"urls":["wss://relay.example/"]}"#,
    ];
    for (kind, seed) in seeds.iter().enumerate() {
        let mut accepted_mutations = 0;
        for position in (0..seed.len()).step_by((seed.len() / 24).max(1)) {
            for byte in [0, b'0', b'X', b'a', b'\\', 0xff] {
                if seed[position] == byte {
                    continue;
                }
                let mut mutated = seed.to_vec();
                mutated[position] = byte;
                fs::write(&input, &mutated).unwrap();
                let accepted = match kind {
                    0 => match IdentityFile::new(&input).load() {
                        Ok(Some(value)) => {
                            IdentityFile::new(&output).save(&value).unwrap();
                            true
                        }
                        _ => false,
                    },
                    1 => match RosterFile::new(&input).load_optional_records() {
                        Ok(Some(value)) => {
                            RosterFile::new(&output)
                                .save_optional_records(&value)
                                .unwrap();
                            true
                        }
                        _ => false,
                    },
                    2 => match RelayFile::new(&input).load() {
                        Ok(value) => {
                            RelayFile::new(&output).save(&value).unwrap();
                            true
                        }
                        _ => false,
                    },
                    _ => unreachable!(),
                };
                if accepted {
                    accepted_mutations += 1;
                    assert_eq!(
                        fs::read(&output).unwrap(),
                        mutated,
                        "kind {kind}, byte {position}"
                    );
                }
            }
        }
        assert!(
            accepted_mutations > 0,
            "no accepted mutations for kind {kind}"
        );
    }
}

#[test]
fn optional_roster_records_preserve_null_empty_and_missing() {
    let dir = Temp::new();
    let path = dir.0.join("roster.json");
    let store = RosterFile::new(&path);
    assert_eq!(store.load_optional_records().unwrap(), None);
    let records = vec![None, Some(vec![]), Some(vec![1, 2, 3])];
    store.save_optional_records(&records).unwrap();
    assert_eq!(
        fs::read(&path).unwrap(),
        br#"{"version":1,"records":[null,"","AQID"]}"#
    );
    assert_eq!(store.load_optional_records().unwrap(), Some(records));
    let before = fs::read(&path).unwrap();
    assert!(store.save_optional_records(&vec![None; 2049]).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    fs::write(&path, br#"{"version":1,"records":[null,"AB=="]}"#).unwrap();
    assert!(store.load_optional_records().is_err());
}

#[test]
fn optional_guest_records_preserve_null_and_fail_closed() {
    let dir = Temp::new();
    let store = GuestRosterDir::new(&dir.0);
    let id = [3; 32];
    assert!(matches!(
        store.load_optional_records(id),
        Err(StoreError::Missing)
    ));
    let records = vec![Some(vec![]), None, Some(vec![1])];
    store.save_optional_records(id, &records).unwrap();
    assert_eq!(store.load_optional_records(id).unwrap(), records);
    assert!(matches!(
        store.save_optional_records(id, &vec![None; 2049]),
        Err(StoreError::Limit)
    ));
    assert_eq!(store.load_optional_records(id).unwrap(), records);
}

#[test]
fn roster_trait_objects_preserve_null_and_missing_records() {
    use keywire::roster::store::MemoryStore;
    let dir = Temp::new();
    let stores: Vec<Box<dyn RosterStore>> = vec![
        Box::new(MemoryStore::default()),
        Box::new(RosterFile::new(dir.0.join("roster.json"))),
    ];
    let records = vec![None, Some(vec![]), Some(vec![1, 2, 3])];
    for store in stores {
        assert_eq!(store.load_optional_records().unwrap(), None);
        store.save_optional_records(&records).unwrap();
        assert_eq!(
            store.load_optional_records().unwrap(),
            Some(records.clone())
        );
        assert_eq!(store.load().unwrap(), [vec![], vec![], vec![1, 2, 3]]);
        store.save(&[]).unwrap();
        assert_eq!(store.load_optional_records().unwrap(), Some(vec![]));
    }
}

#[test]
fn guest_roster_trait_objects_preserve_null_records_and_capacity() {
    use keywire::guest::MemoryGuestRosterStore;
    let dir = Temp::new();
    let stores: Vec<Box<dyn GuestRosterStore>> = vec![
        Box::new(MemoryGuestRosterStore::new(1).unwrap()),
        Box::new(GuestRosterDir::new(&dir.0)),
    ];
    let id = [8; 32];
    let records = vec![None, Some(vec![]), Some(vec![1, 2])];
    for store in stores {
        assert!(matches!(
            store.load_optional_records(id),
            Err(StoreError::Missing)
        ));
        store.save_optional_records(id, &records).unwrap();
        assert_eq!(store.load_optional_records(id).unwrap(), records);
        assert_eq!(store.load(id).unwrap(), [vec![], vec![], vec![1, 2]]);
        assert!(store.save_optional_records(id, &vec![None; 2049]).is_err());
        assert_eq!(store.load_optional_records(id).unwrap(), records);
    }
}

#[test]
fn default_lossless_store_methods_refuse_unrepresentable_records() {
    use keywire::roster::store::{MemoryStore, StoreError as RosterError};
    #[derive(Debug, Default)]
    struct BasicStore(MemoryStore);
    impl RosterStore for BasicStore {
        fn load(&self) -> Result<Vec<Vec<u8>>, RosterError> {
            self.0.load()
        }
        fn save(&self, records: &[Vec<u8>]) -> Result<(), RosterError> {
            self.0.save(records)
        }
    }
    let store = BasicStore::default();
    store.save(&[vec![7]]).unwrap();
    assert!(store.save_optional_records(&[None]).is_err());
    assert_eq!(
        store.load_optional_records().unwrap(),
        Some(vec![Some(vec![7])])
    );
    assert!(
        store
            .save_optional_records(&vec![Some(vec![]); 2049])
            .is_err()
    );
    assert_eq!(store.load().unwrap(), [vec![7]]);
}

#[test]
fn optional_guest_memory_records_respect_network_capacity() {
    use keywire::guest::MemoryGuestRosterStore;
    let store = MemoryGuestRosterStore::new(1).unwrap();
    store.save_optional_records([1; 32], &[None]).unwrap();
    assert_eq!(
        store.save_optional_records([2; 32], &[None]),
        Err(StoreError::Limit)
    );
    assert_eq!(store.load_optional_records([1; 32]).unwrap(), [None]);
    assert!(matches!(
        store.load_optional_records([2; 32]),
        Err(StoreError::Missing)
    ));
}
