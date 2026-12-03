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

#[test]
fn loopback_handshake_view_and_proof_follow_feature_negotiation() {
    use keywire::{noise, proto::v1::HandshakeReply};
    use prost::Message;
    let dialer = view("127.0.0.1:50000", "127.0.0.1:8080").encode();
    let proof = [7; 32];
    let mut too_long = dialer.to_vec();
    too_long.push(0);
    assert!(View::try_from(too_long.as_slice()).is_err());
    let reply = noise::encode_ik_reply(1, &dialer, &proof).unwrap();
    let decoded = noise::decode_ik_reply(&reply, 1, true).unwrap();
    assert_eq!(decoded.loopback.as_ref(), dialer);
    assert_eq!(decoded.loopback_proof.as_ref(), proof);
    assert!(noise::decode_ik_reply(&reply, 1, false).is_err());
    for invalid in [&proof[..31], &[7; 33][..]] {
        let wire = HandshakeReply {
            features: 1,
            loopback: dialer.to_vec().into(),
            loopback_proof: invalid.to_vec().into(),
        }
        .encode_to_vec();
        assert!(noise::decode_ik_reply(&wire, 1, true).is_err());
    }
    let wire = HandshakeReply {
        features: 1,
        loopback_proof: proof.to_vec().into(),
        ..Default::default()
    }
    .encode_to_vec();
    assert!(noise::decode_ik_reply(&wire, 1, true).is_err());
    assert!(
        noise::encode_credentials(&[], 0, &dialer, &proof)
            .unwrap()
            .is_empty()
    );
    assert!(
        noise::encode_ik_reply(0, &dialer, &proof)
            .unwrap()
            .is_empty()
    );
}
