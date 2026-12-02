use keywire::{guest, identity::Domain};
use serde::Deserialize;

#[derive(Deserialize)]
struct Case {
    name: String,
    serving_network: String,
    now_ms: i64,
    remote_static: String,
    guest_hello: String,
    accepted: bool,
}
#[test]
fn hello_vectors() {
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/hello.json")).unwrap();
    for c in cases {
        let network = hex::decode(c.serving_network).unwrap().try_into().unwrap();
        let key = hex::decode(c.remote_static).unwrap().try_into().unwrap();
        let bytes = hex::decode(c.guest_hello).unwrap();
        let result = guest::decode_hello(&bytes).and_then(|hello| {
            guest::admit_hello(
                &hello,
                network,
                [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                key,
                c.now_ms,
                &Domain::default(),
                false,
            )
        });
        assert_eq!(result.is_ok(), c.accepted, "{}", c.name);
    }
}
