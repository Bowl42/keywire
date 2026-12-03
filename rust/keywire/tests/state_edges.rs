use keywire::state::{
    blobtree,
    limits::{Limits, SharedLimits},
    shared::{Entry, Index, Outcome},
    wire::{self, Counts},
};
use std::io::{self, Cursor, Read};

const COUNTS: Counts = Counts {
    page_entries: 4,
    max_collections: 2,
};

fn frame(message: &[u8]) -> Vec<u8> {
    let mut bytes = (message.len() as u32).to_be_bytes().to_vec();
    bytes.extend_from_slice(message);
    bytes
}

#[test]
fn head_stops_before_payload_and_checks_cuts() {
    let mut oversized = Cursor::new(4097u32.to_be_bytes());
    assert!(matches!(
        wire::read_head(&mut oversized, 4096, 64, COUNTS),
        Err(wire::Error::Frame)
    ));
    let msg = [8, 1, 58, 10, 10, 3, b's', b'u', b'm', 18, 3, 1, 2, 3];
    let bytes = frame(&msg);
    let mut cursor = Cursor::new(&bytes);
    let head = wire::read_head(&mut cursor, 4096, 64, COUNTS).unwrap();
    assert_eq!(
        (head.version, head.body, head.name.as_str(), head.payload),
        (1, wire::BODY_QUERY, "sum", 3)
    );
    assert!(head.deferred());
    assert!(head.rest().is_ok());
    for end in 1..bytes.len() {
        let mut cursor = Cursor::new(&bytes[..end]);
        let result = wire::read_head(&mut cursor, 4096, 64, COUNTS).and_then(|h| h.rest());
        assert!(
            matches!(result, Err(wire::Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof),
            "cut {end}"
        );
    }
    let mut cursor = Cursor::new(&bytes);
    let head = wire::read_head(&mut cursor, 4096, 64, COUNTS).unwrap();
    assert_eq!(head.payload, 3);
    drop(head);
    assert_eq!(cursor.position() as usize, bytes.len() - 3);
}

#[test]
fn head_rejects_malformed_and_stops_for_other_version() {
    let invalid: &[&[u8]] = &[
        &[],
        &[8, 1],
        &[8, 0],
        &[8, 0x81, 0],
        &[8, 1, 58, 3, 10, 1, 255],
        &[8, 1, 58, 4, 10, 0, 18, 0],
        &[8, 1, 58, 5, 10, 1, b'q', 18, 2],
        &[8, 1, 58, 6, 10, 1, b'q', 10, 1, b'q'],
        &[8, 1, 58, 2, 8, 1],
        &[8, 1, 50, 3, 10, 1, 1],
    ];
    for msg in invalid {
        let bytes = frame(msg);
        let mut c = Cursor::new(bytes);
        assert!(
            wire::read_head(&mut c, 4096, 64, COUNTS).is_err(),
            "{msg:?}"
        );
    }
    let bytes = frame(&[8, 2, 58, 3, 10, 1, b'q']);
    let mut c = Cursor::new(bytes);
    let h = wire::read_head(&mut c, 4096, 64, COUNTS).unwrap();
    assert_eq!(h.version, 2);
    drop(h);
    assert_eq!(c.position(), 6);
}

#[test]
fn head_and_reader_take_envelope_vectors_alike() {
    let path = format!(
        "{}/../../testdata/vectors/state/envelope.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    for (key, valid) in [("valid", true), ("refused", false)] {
        for case in v[key].as_array().unwrap() {
            let bytes = hex::decode(case["hex"].as_str().unwrap()).unwrap();
            let mut c = Cursor::new(&bytes);
            let result = wire::read_head(&mut c, 4096, 64, COUNTS).and_then(|h| {
                if h.version == 1 {
                    h.rest().map(Some)
                } else {
                    Ok(None)
                }
            });
            if valid {
                let full = wire::read(Cursor::new(&bytes), 4096, COUNTS).unwrap().0;
                if full.version == 1 {
                    assert_eq!(result.unwrap().unwrap(), full, "{}", case["why"]);
                }
            } else {
                assert!(
                    result.is_err() || result.unwrap().is_none(),
                    "{}",
                    case["why"]
                );
            }
        }
    }
}

struct NoRead;
impl Read for NoRead {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("source read before bounds checked")
    }
}
#[test]
fn blob_refuses_before_read_and_hash_pages_are_bounded() {
    assert!(matches!(
        blobtree::hash_blob(NoRead, 1, 2),
        Err(blobtree::Error::ChunkSize)
    ));
    assert!(matches!(
        blobtree::hash_blob(NoRead, 65536 * 65536 + 1, 65536),
        Err(blobtree::Error::TooLarge)
    ));
    assert_eq!(
        blobtree::chunks(u64::MAX, 65536).unwrap(),
        u64::MAX / 65536 + 1
    );
    let chunk = blobtree::MIN_CHUNK_SIZE;
    for (size, expected) in [
        (0, 0),
        (1, 1),
        (chunk, 1),
        (chunk + 1, 2),
        (u64::MAX, u64::MAX / chunk + 1),
        (u64::MAX - 1, u64::MAX / chunk + 1),
        (u64::MAX - u64::MAX % chunk, u64::MAX / chunk),
    ] {
        assert_eq!(blobtree::chunks(size, chunk).unwrap(), expected);
    }
    for size in [u64::MAX, u64::MAX - 1, u64::MAX - chunk + 2] {
        assert!(matches!(
            blobtree::hash_blob(NoRead, size, chunk),
            Err(blobtree::Error::TooLarge)
        ));
    }
    let mut list = [[0; 32]; 2];
    assert!(blobtree::take_hashes(&mut list, 0, &[]).is_err());
    assert!(blobtree::take_hashes(&mut list, 0, &[1; 31]).is_err());
    assert!(blobtree::take_hashes(&mut list, 1, &[1; 64]).is_err());
    assert!(blobtree::take_hashes(&mut list, 0, &vec![1; 1025 * 32]).is_err());
    assert_eq!(blobtree::take_hashes(&mut list, 0, &[7; 64]).unwrap(), 2);
    assert_eq!(list, [[7; 32]; 2]);
}

#[test]
fn staged_entries_are_bounded_and_committed_atomically() {
    let l = SharedLimits::default()
        .with_defaults(Limits::default())
        .unwrap();
    let mut index = Index::new("collection".into(), l).unwrap();
    let entry = |id: &str, time, counter, deleted| Entry {
        id: id.into(),
        value: if deleted { vec![] } else { vec![1] },
        deleted,
        time_ms: time,
        counter,
        writer: [1; 32],
    };
    let mut small = l;
    small.max_entries = 2;
    let mut stage = index.stage();
    assert_eq!(
        stage.merge_with_limits(entry("a", 10, 0, false), 10, true, small),
        Outcome::Applied
    );
    assert_eq!(
        stage.merge_with_limits(entry("b", 10, 0, false), 10, true, small),
        Outcome::Applied
    );
    assert_eq!(
        stage.merge_with_limits(entry("c", 10, 0, false), 10, true, small),
        Outcome::Full
    );
    assert_eq!(stage.next(10), (10, 1));
    assert_eq!(stage.changed().count(), 2);
    drop(stage);
    assert!(index.is_empty());
    let mut stage = index.stage();
    assert_eq!(
        stage.merge(entry("a", 10, 0, true), 10, false),
        Outcome::Applied
    );
    stage.commit();
    assert_eq!(index.len(), 1);
    assert_eq!(index.lapsed(10 + l.retention_ms as i64).count(), 0);
    assert_eq!(
        index.lapsed(11 + l.retention_ms as i64).collect::<Vec<_>>(),
        ["a"]
    );
    let old = index.digests();
    index.remove("a");
    assert_ne!(old, index.digests());
}

#[test]
fn state_limit_boundaries_and_defaults() {
    macro_rules! check {
        ($field:ident, $lo:expr, $hi:expr) => {{
            let mut l = Limits::default();
            l.$field = $lo;
            assert!(l.with_defaults().is_ok(), "{} min", stringify!($field));
            l.$field = $hi;
            assert!(l.with_defaults().is_ok(), "{} max", stringify!($field));
            l.$field = $hi + 1;
            assert!(l.with_defaults().is_err(), "{} over", stringify!($field));
            if $lo > 1 {
                l.$field = $lo - 1;
                assert!(l.with_defaults().is_err(), "{} under", stringify!($field));
            }
        }};
    }
    check!(max_name, 1, 65535);
    check!(max_value, 1, 16777216);
    check!(max_payload, 1, 16777216);
    check!(page_entries, 1, 65536);
    check!(page_bytes, 1024, 16777216);
    check!(max_query_args, 1, 16777216);
    check!(max_query_result, 1, 16777216);
    check!(max_channel_message, 1, 16777216);
    check!(querying, 1, 1024);
    check!(reading, 1, 1024);
    check!(writing, 1, 1024);
    check!(commanding, 1, 4096);
    check!(channels_per_conn, 1, 4096);
    check!(syncs_per_conn, 1, 16);
    check!(max_collections, 1, 1024);
    check!(tx_rows, 1, 1048576);
    check!(tx_bytes, 1024, 1073741824);
    check!(live_rows, 1, u32::MAX as u64);
    check!(live_bytes, 1024, 1 << 40);
    check!(max_outcomes, 1, u32::MAX as u64);
    check!(authorizing, 1, 1024);
    check!(authorize_queue, 1, 65536);
    assert_eq!(
        Limits::default().with_defaults().unwrap(),
        Limits::defaults()
    );
    let l = Limits {
        chunk_size: 65536,
        ..Limits::default()
    }
    .with_defaults()
    .unwrap();
    assert_eq!(l.max_blob, 65536 * 65536);
    assert!(
        Limits {
            chunk_size: 65537,
            ..Limits::default()
        }
        .with_defaults()
        .is_err()
    );
    assert!(
        Limits {
            chunk_size: 65536,
            max_blob: 65536 * 65536 + 1,
            ..Limits::default()
        }
        .with_defaults()
        .is_err()
    );
    assert!(
        Limits {
            outcome_age: std::time::Duration::from_secs(3599),
            ..Limits::default()
        }
        .with_defaults()
        .is_err()
    );
    assert!(
        Limits {
            outcome_age: std::time::Duration::from_secs(3600) + std::time::Duration::from_nanos(1),
            ..Limits::default()
        }
        .with_defaults()
        .is_ok()
    );
    assert!(
        Limits {
            outcome_age: std::time::Duration::from_secs(365 * 86400)
                + std::time::Duration::from_nanos(1),
            ..Limits::default()
        }
        .with_defaults()
        .is_err()
    );
    let s = SharedLimits::default()
        .with_defaults(Limits {
            max_name: 10,
            max_value: 20,
            ..Limits::default()
        })
        .unwrap();
    assert_eq!((s.max_id, s.max_value), (10, 20));
    assert!(
        SharedLimits {
            max_id: 257,
            ..SharedLimits::default()
        }
        .with_defaults(Limits::default())
        .is_err()
    );
    assert!(
        SharedLimits {
            max_value: 100,
            max_bytes: 99,
            ..SharedLimits::default()
        }
        .with_defaults(Limits::default())
        .is_err()
    );
    assert!(
        SharedLimits {
            retention_ms: 1,
            max_skew_ms: 2,
            ..SharedLimits::default()
        }
        .with_defaults(Limits::default())
        .is_err()
    );
}

#[test]
fn framing_bounds_and_failure_text() {
    assert!(matches!(
        wire::read(Cursor::new([]), 10, COUNTS),
        Err(wire::Error::Eof)
    ));
    assert!(
        matches!(wire::read(Cursor::new([0,0]), 10, COUNTS), Err(wire::Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
    );
    let bytes = 100u32.to_be_bytes();
    let mut c = Cursor::new(bytes);
    assert!(matches!(
        wire::read(&mut c, 99, COUNTS),
        Err(wire::Error::Frame)
    ));
    assert_eq!(c.position(), 4);
    assert!(wire::valid_code("not_found"));
    for code in ["", "Not_found", "with-hyphen", &"x".repeat(65)] {
        assert!(!wire::valid_code(code));
    }
    assert!(wire::valid_message(&"x".repeat(256)));
    assert!(!wire::valid_message(&"x".repeat(257)));
}

#[test]
fn head_checks_name_id_and_body_order_before_payload() {
    fn body(tag: u8, fields: &[u8]) -> Vec<u8> {
        let mut msg = vec![8, 1, tag, fields.len() as u8];
        msg.extend_from_slice(fields);
        frame(&msg)
    }
    let id = [7u8; 16];
    let mut fields = vec![10, 16];
    fields.extend_from_slice(&id);
    fields.extend_from_slice(&[18, 3, b'p', b'u', b't', 26, 2, 42, 43]);
    let bytes = body(50, &fields);
    let mut c = Cursor::new(bytes);
    let h = wire::read_head(&mut c, 4096, 64, COUNTS).unwrap();
    assert_eq!(h.id, id);
    assert_eq!(h.name, "put");
    assert_eq!(h.payload, 2);
    assert!(h.rest().is_ok());
    let fields = [
        10, 15, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 18, 1, b'x',
    ];
    let bytes = body(50, &fields);
    assert!(wire::read_head(&mut Cursor::new(bytes), 4096, 64, COUNTS).is_err());
    let bytes = body(58, &[10, 3, b'a', b'b', b'c']);
    assert!(wire::read_head(&mut Cursor::new(bytes), 4096, 2, COUNTS).is_err());
    for (n, len) in [
        (0, 1),
        (127, 1),
        (128, 2),
        (16383, 2),
        (16384, 3),
        ((1u64 << 63) - 1, 9),
        (1u64 << 63, 10),
        (u64::MAX, 10),
    ] {
        assert_eq!(wire::varint_len(n), len);
    }
}

#[test]
fn random_access_blob_hashing_checks_cancellation_and_short_reads() {
    let data = vec![9u8; 65537];
    let expected = blobtree::hash_blob(Cursor::new(&data), data.len() as u64, 65536).unwrap();
    let actual = blobtree::hash_blob_at(
        |offset, buf| {
            let n = buf.len();
            buf.copy_from_slice(&data[offset as usize..offset as usize + n]);
            Ok(n)
        },
        data.len() as u64,
        65536,
        || false,
    )
    .unwrap();
    assert_eq!(actual, expected);
    assert!(matches!(
        blobtree::hash_blob_at(|_, _| panic!("read after cancellation"), 1, 65536, || true),
        Err(blobtree::Error::Cancelled)
    ));
    assert!(
        matches!(blobtree::hash_blob_at(|_, _| Ok(0), 1, 65536, || false), Err(blobtree::Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
    );
}

#[test]
fn open_refuses_core_service_and_excessive_debounce() {
    use keywire::state::{config::Timeouts, limits::Limits, query_server::QueryServer};
    use std::time::Duration;
    assert!(QueryServer::new(3, Limits::default(), Timeouts::default(), 1).is_err());
    assert!(
        QueryServer::new(
            16,
            Limits::default(),
            Timeouts {
                debounce: Duration::from_secs(86_400),
                ..Default::default()
            },
            1
        )
        .is_err()
    );
}
