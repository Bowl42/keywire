use keywire::compress::loopback::{self, LoopbackError, Role, View};
use std::net::SocketAddr;
fn view(local: &str, remote: &str) -> View {
    View::new(
        local.parse::<SocketAddr>().unwrap(),
        remote.parse::<SocketAddr>().unwrap(),
    )
    .unwrap()
}

#[test]
fn views_round_trip_and_compare_both_socket_ends() {
    let dial = view("127.0.0.1:50000", "127.0.0.1:8080");
    let peer = view("127.0.0.1:8080", "127.0.0.1:50000");
    assert!(dial.mirrored(&peer));
    assert_eq!(View::try_from(dial.encode().as_slice()).unwrap(), dial);
    assert!(view("[::1]:50000", "[::1]:8080").mirrored(&view("[::1]:8080", "[::1]:50000")));
    assert!(!dial.mirrored(&view("127.0.0.1:8080", "127.0.0.1:50001")));
    assert_eq!(
        dial,
        view("[::ffff:127.0.0.1]:50000", "[::ffff:127.0.0.1]:8080")
    );
    assert_eq!(
        View::try_from(&dial.encode()[..35]),
        Err(LoopbackError::ViewLength)
    );
    assert!(
        View::new(
            "10.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap()
        )
        .is_err()
    );
    assert!(View::new("127.0.0.1:1".parse().unwrap(), "[::2]:2".parse().unwrap()).is_err());
}

#[test]
fn claim_and_proof_validation() {
    let view = view("127.0.0.1:50000", "127.0.0.1:8080").encode();
    let secret = std::array::from_fn(|i| i as u8);
    let ephemeral = secret;
    let proof = loopback::proof(&secret, "example-host", &ephemeral, Role::Dialer).unwrap();
    assert_eq!(
        hex::encode(proof),
        "a3cba1610ee85f0286223b5c3a8c99bad8a2c4aa7a535c7803dd3758935552b9"
    );
    assert!(loopback::verify(
        &secret,
        "example-host",
        &ephemeral,
        Role::Dialer,
        &proof
    ));
    let own = View::try_from(view.as_slice()).unwrap();
    let mirrored = View::new(own.remote(), own.local()).unwrap();
    assert!(loopback::end_to_end(
        Some(&own),
        Some(&mirrored),
        &secret,
        "example-host",
        &ephemeral,
        Role::Dialer,
        &proof
    ));
    assert!(!loopback::end_to_end(
        Some(&own),
        Some(&mirrored),
        &secret,
        "example-host",
        &ephemeral,
        Role::Dialer,
        &[]
    ));
    assert!(!loopback::end_to_end(
        Some(&own),
        None,
        &secret,
        "example-host",
        &ephemeral,
        Role::Dialer,
        &proof
    ));
    assert!(!loopback::verify(
        &secret,
        "other-host",
        &ephemeral,
        Role::Dialer,
        &proof
    ));
    assert!(!loopback::verify(
        &secret,
        "example-host",
        &ephemeral,
        Role::Responder,
        &proof
    ));
    assert!(
        loopback::validate_claim(1, &view, &proof)
            .unwrap()
            .is_some()
    );
    assert!(loopback::validate_claim(1, &view, &[]).unwrap().is_some());
    assert_eq!(
        loopback::validate_claim(0, &view, &proof),
        Err(LoopbackError::Features)
    );
    assert_eq!(
        loopback::validate_claim(1, &[], &proof),
        Err(LoopbackError::Proof)
    );
    assert_eq!(
        loopback::validate_claim(1, &view, &proof[..31]),
        Err(LoopbackError::Proof)
    );
    assert_eq!(
        loopback::validate_reply(1, false, &view, &proof),
        Err(LoopbackError::Unsolicited)
    );
    assert_eq!(
        loopback::validate_reply(0, true, &view, &proof),
        Err(LoopbackError::Unsolicited)
    );
    assert_eq!(loopback::validate_claim(0, &[], &[]), Ok(None));
}
