use keywire::state::{blobtree, wire};
use serde_json::Value;
use std::io::Cursor;

fn vectors(name: &str) -> Value {
    let path = format!(
        "{}/../../testdata/vectors/state/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[test]
fn command_vectors() {
    for v in vectors("command")["vectors"].as_array().unwrap() {
        let payload = hex::decode(v["payload"].as_str().unwrap()).unwrap();
        let digest = wire::command_digest(v["name"].as_str().unwrap(), &payload).unwrap();
        assert_eq!(hex::encode(digest), v["digest"].as_str().unwrap());
    }
}

#[test]
fn blob_vectors() {
    for v in vectors("blob")["vectors"].as_array().unwrap() {
        let size = v["size"].as_u64().unwrap();
        let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let (digest, hashes) =
            blobtree::hash_blob(Cursor::new(data), size, v["chunkSize"].as_u64().unwrap()).unwrap();
        assert_eq!(hex::encode(digest), v["digest"].as_str().unwrap());
        let expected: Vec<_> = v["hashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        assert_eq!(hashes.iter().map(hex::encode).collect::<Vec<_>>(), expected);
    }
}

#[test]
fn envelope_vectors() {
    let v = vectors("envelope");
    let counts = wire::Counts {
        page_entries: v["pageEntries"].as_u64().unwrap() as usize,
        max_collections: v["maxCollections"].as_u64().unwrap() as usize,
    };
    let bound = v["bound"].as_u64().unwrap() as usize;
    for (key, valid) in [("valid", true), ("refused", false)] {
        for case in v[key].as_array().unwrap() {
            let bytes = hex::decode(case["hex"].as_str().unwrap()).unwrap();
            assert_eq!(
                wire::read(Cursor::new(bytes), bound, counts).is_ok(),
                valid,
                "{}",
                case["why"]
            );
        }
    }
}

#[test]
fn frame_vectors() {
    use keywire::state::limits::{Limits, SharedLimits, frame_bound};
    for case in vectors("frames")["vectors"].as_array().unwrap() {
        let v = &case["limits"];
        let num = |name: &str| v[name].as_u64().unwrap();
        let limits = Limits {
            max_name: num("maxName"),
            max_value: num("maxValue"),
            max_payload: num("maxPayload"),
            page_entries: num("pageEntries"),
            page_bytes: num("pageBytes"),
            max_query_args: num("maxQueryArgs"),
            max_query_result: num("maxQueryResult"),
            max_channel_message: num("maxChannelMessage"),
            max_collections: num("maxCollections"),
            ..Limits::default()
        };
        let pairs = v["shared"].as_array().unwrap();
        let shared: Vec<_> = pairs
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| SharedLimits {
                max_id: p[0].as_u64().unwrap(),
                max_value: p[1].as_u64().unwrap(),
                ..SharedLimits::default()
            })
            .collect();
        assert_eq!(
            frame_bound(limits, &shared).unwrap_or(0) as u64,
            case["bound"].as_u64().unwrap(),
            "{}",
            case["why"]
        );
    }
}

#[test]
fn shared_vectors() {
    use keywire::state::{
        limits::{Limits, SharedLimits},
        shared::{self, Index, Outcome},
    };
    let v = vectors("shared");
    let limits = SharedLimits::default()
        .with_defaults(Limits::default())
        .unwrap();
    let collection = v["collection"].as_str().unwrap();
    let now = v["nowMs"].as_i64().unwrap();
    let read = |hexstr: &str| shared::decode(&hex::decode(hexstr).unwrap(), limits).unwrap();
    for c in v["entries"].as_array().unwrap() {
        let bytes = hex::decode(c["hex"].as_str().unwrap()).unwrap();
        let e = shared::decode(&bytes, limits);
        assert_eq!(e.is_ok(), c["valid"].as_bool().unwrap(), "{}", c["why"]);
        if let Ok(e) = e {
            assert_eq!(
                hex::encode(shared::hash(collection, &e)),
                c["hash"].as_str().unwrap()
            );
            assert_eq!(
                shared::bucket(collection, &e.id),
                c["bucket"].as_u64().unwrap() as usize
            );
        }
    }
    for c in v["order"].as_array().unwrap() {
        let a = read(c["lower"].as_str().unwrap());
        let b = read(c["higher"].as_str().unwrap());
        assert!(shared::compare(&a, &b).is_lt(), "{}", c["why"]);
        assert!(shared::compare(&b, &a).is_gt());
    }
    let mut index = Index::new(collection.to_owned(), limits).unwrap();
    {
        let mut s = index.stage();
        for h in v["digests"]["entries"].as_array().unwrap() {
            assert_eq!(
                s.merge(read(h.as_str().unwrap()), now, false),
                Outcome::Applied
            );
        }
        s.commit();
    }
    let actual: Vec<_> = index.digests().iter().map(hex::encode).collect();
    let expected: Vec<_> = v["digests"]["buckets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert_eq!(actual, expected);
    let mut small = limits;
    small.max_entries = v["merge"]["limits"]["maxEntries"].as_u64().unwrap();
    small.max_bytes = v["merge"]["limits"]["maxBytes"].as_u64().unwrap();
    let mut index = Index::new(collection.to_owned(), limits).unwrap();
    for c in v["merge"]["steps"].as_array().unwrap() {
        let m: keywire::proto::state::SharedEntry =
            keywire::proto::decode(&hex::decode(c["hex"].as_str().unwrap()).unwrap()).unwrap();
        let e = shared::Entry {
            id: m.id,
            value: m.value.to_vec(),
            deleted: m.deleted,
            time_ms: m.time_ms,
            counter: m.counter,
            writer: m.writer.as_ref().try_into().unwrap(),
        };
        let mut s = index.stage();
        let result = s.merge_with_limits(e, now, true, small);
        assert_eq!(
            format!("{result:?}").to_lowercase(),
            c["outcome"].as_str().unwrap(),
            "{}",
            c["why"]
        );
        s.commit();
    }
    let ids: Vec<_> = index.entries().map(|e| e.id.as_str()).collect();
    let expected: Vec<_> = v["merge"]["ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| read(x.as_str().unwrap()).id)
        .collect();
    assert_eq!(ids, expected);
    for c in v["next"].as_array().unwrap() {
        let mut index = Index::new(collection.to_owned(), limits).unwrap();
        let mut s = index.stage();
        for h in c["entries"].as_array().unwrap() {
            assert_eq!(
                s.merge(read(h.as_str().unwrap()), now, false),
                Outcome::Applied
            );
        }
        assert_eq!(
            s.next(now),
            (
                c["timeMs"].as_u64().unwrap(),
                c["counter"].as_u64().unwrap() as u32
            ),
            "{}",
            c["why"]
        );
    }
    let mut ids: Vec<_> = v["unicodeOrder"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    let expected = ids.clone();
    ids.sort();
    assert_eq!(ids, expected);
}
