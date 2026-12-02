use keywire::{
    identity::Domain,
    proto::v1::{GuestHello, RelayHello},
    relay::admission::{self, Admission},
};

fn check(hello: &RelayHello) -> Result<Admission, admission::Refused> {
    admission::verify(hello, [1; 32], [2; 32], &[3; 32], 1_000, &Domain::default())
}

#[test]
fn pairing_accepts_only_valid_shape() {
    let mut hello = RelayHello {
        pair_node: vec![4; 16].into(),
        ..Default::default()
    };
    assert_eq!(
        check(&hello).unwrap(),
        Admission::Pairing {
            node: [4; 16],
            knock: false
        }
    );
    hello.knock = true;
    assert_eq!(
        check(&hello).unwrap(),
        Admission::Pairing {
            node: [4; 16],
            knock: true
        }
    );
    hello.pair_node = vec![4; 15].into();
    assert!(check(&hello).is_err());
    hello.pair_node = vec![4; 16].into();
    hello.records.push(vec![1].into());
    assert!(check(&hello).is_err());
    hello.records.clear();
    hello.guest = Some(GuestHello::default());
    assert!(check(&hello).is_err());
    hello.guest = None;
    hello.invite_signature = vec![1].into();
    assert!(check(&hello).is_err());
}

#[test]
fn unknown_empty_and_malformed_credentials_are_refused() {
    let mut hello = RelayHello::default();
    assert!(check(&hello).is_err());
    hello.knock = true;
    assert!(check(&hello).is_err());
    hello.knock = false;
    hello.records = vec![vec![1].into(); 17];
    assert!(check(&hello).is_err());
    hello.records = vec![vec![0; 1537].into()];
    assert!(check(&hello).is_err());
    hello.records.clear();
    hello.guest = Some(GuestHello::default());
    assert!(check(&hello).is_err());
}

#[test]
fn guest_hello_vectors_apply_relay_rules() {
    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        serving_network: String,
        now_ms: i64,
        remote_static: String,
        guest_hello: String,
        accepted: bool,
    }
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/hello.json")).unwrap();
    for case in cases {
        let network = hex::decode(case.serving_network)
            .unwrap()
            .try_into()
            .unwrap();
        let key = hex::decode(case.remote_static).unwrap().try_into().unwrap();
        let bytes = hex::decode(case.guest_hello).unwrap();
        let result = keywire::guest::decode_hello(&bytes).ok().and_then(|guest| {
            let hello = RelayHello {
                guest: Some(guest),
                ..Default::default()
            };
            admission::verify(
                &hello,
                network,
                key,
                &[0; 32],
                case.now_ms,
                &Domain::default(),
            )
            .ok()
        });
        // A relay requires an invite proof when there is no share. Unlike a
        // serving node, it accepts a valid token for any node in the network.
        let expected = if case.name == "valid-invite-only" {
            false
        } else if case.name == "another-node" {
            true
        } else {
            case.accepted
        };
        assert_eq!(result.is_some(), expected, "{}", case.name);
    }
}

#[test]
fn device_credentials_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/roster/credentials.json"
    ))
    .unwrap();
    let network = hex::decode(vectors["network_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let now = vectors["now"].as_i64().unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let key = hex::decode(case["noise"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let records: Vec<_> = case["expect"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| hex::decode(s.as_str().unwrap()).unwrap().into())
            .collect();
        let expected = !records.is_empty();
        let hello = RelayHello {
            records,
            ..Default::default()
        };
        let result = admission::verify(&hello, network, key, &[0; 32], now, &Domain::default());
        assert_eq!(result.is_ok(), expected, "{}", case["name"]);
    }
}
