use keywire::{
    guest::Grantee,
    guest_relay::{Error, GuestSessionLimits, GuestSessionSlots, RelayGuest},
};

fn guest(id: u8, anonymous: bool) -> RelayGuest {
    RelayGuest {
        key: [id; 32],
        grantee: Grantee {
            id: [id; 32],
            anonymous,
        },
        node: [1; 16],
        share: Some([2; 16]),
        expires_ms: 0,
    }
}
#[test]
fn relay_guest_can_forward_only_to_its_token_node() {
    let admitted = guest(1, false);
    assert!(admitted.permits_target([1; 16]));
    assert!(!admitted.permits_target([2; 16]));
}
#[test]
fn relay_guest_slots_enforce_each_bound_and_release_on_drop() {
    let a = [1; 32];
    let b = [2; 32];
    let slots = GuestSessionSlots::new(GuestSessionLimits {
        total: 3,
        per_network: 2,
        per_grantee: 1,
    });
    let first = slots.try_acquire(a, &guest(1, false)).unwrap();
    assert!(matches!(
        slots.try_acquire(a, &guest(1, false)),
        Err(Error::Busy)
    ));
    let second = slots.try_acquire(a, &guest(2, false)).unwrap();
    assert!(matches!(
        slots.try_acquire(a, &guest(3, false)),
        Err(Error::Busy)
    ));
    let third = slots.try_acquire(b, &guest(1, false)).unwrap();
    assert!(matches!(
        slots.try_acquire(b, &guest(3, false)),
        Err(Error::Busy)
    ));
    drop(first);
    let replacement = slots.try_acquire(a, &guest(3, false)).unwrap();
    drop((second, third, replacement));
    assert!(slots.try_acquire(a, &guest(1, false)).is_ok());
}
#[test]
fn relay_groups_all_anonymous_guests_per_destination() {
    let slots = GuestSessionSlots::new(GuestSessionLimits {
        total: 4,
        per_network: 3,
        per_grantee: 1,
    });
    let first = slots.try_acquire([1; 32], &guest(1, true)).unwrap();
    assert!(matches!(
        slots.try_acquire([1; 32], &guest(2, true)),
        Err(Error::Busy)
    ));
    let another_destination = slots.try_acquire([2; 32], &guest(2, true)).unwrap();
    let network_guest = slots.try_acquire([1; 32], &guest(1, false)).unwrap();
    drop(first);
    let replacement = slots.try_acquire([1; 32], &guest(2, true)).unwrap();
    drop((another_destination, network_guest, replacement));
}
#[test]
fn relay_slot_reservation_is_atomic_across_threads() {
    let slots = GuestSessionSlots::new(GuestSessionLimits {
        total: 1,
        per_network: 1,
        per_grantee: 1,
    });
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(9));
    let held = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    std::thread::scope(|scope| {
        for key in 0..8 {
            let slots = slots.clone();
            let barrier = barrier.clone();
            let held = held.clone();
            scope.spawn(move || {
                barrier.wait();
                if let Ok(permit) = slots.try_acquire([1; 32], &guest(key, false)) {
                    held.lock().unwrap().push(permit);
                }
            });
        }
        barrier.wait();
    });
    assert_eq!(held.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn relay_invite_handshake_binds_the_actual_noise_transcript() {
    use keywire::{
        guest,
        guest_relay::{self, AcceptGuest},
        identity::{Domain, Keypair, Signer},
        noise::{self, Handshake, NoisePattern, Pattern},
        path::{FramedStream, Path},
        proto::{self, v1},
    };
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/tokens.json")).unwrap();
    let case = vectors
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == "invite")
        .unwrap();
    let network: [u8; 32] = hex::decode(case["network"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let time = case["now_ms"].as_i64().unwrap();
    let token: v1::Token =
        proto::decode(&hex::decode(case["token"].as_str().unwrap()).unwrap()).unwrap();
    for mode in ["valid", "binding", "key", "identity"] {
        let relay_key = Keypair::from_private([5; 32]);
        let guest_key = Keypair::from_private([7; 32]);
        let guest_public = guest_key.public;
        let invite_key = Signer::from_seed(&[if mode == "key" { 3 } else { 0 }; 32]);
        let domain = Domain::default();
        let slots = GuestSessionSlots::default();
        let (a, b) = tokio::io::duplex(131_072);
        let client = FramedStream::new(a);
        let server = FramedStream::new(b);
        let wire = token.clone();
        let dial = async {
            let mut hs = Handshake::new(noise::Config {
                pattern: NoisePattern::Xx,
                initiator: true,
                static_key: guest_key,
                prologue: noise::relay_prologue(&network),
                remote_static: None,
                psk: None,
                ephemeral: None,
            })
            .unwrap();
            let first = hs.write_message(&[]).unwrap();
            client
                .send(&noise::first_message(Pattern::Relay, &network, &first).unwrap())
                .await
                .unwrap();
            let mut buffer = vec![0; noise::MAX_MESSAGE];
            let length = client.receive(&mut buffer).await.unwrap();
            hs.read_message(&buffer[..length]).unwrap();
            let binding = if mode == "binding" {
                [0; 32]
            } else {
                hs.hash()
            };
            let grantee = Grantee {
                id: if mode == "identity" {
                    [8; 32]
                } else {
                    guest_public
                },
                anonymous: true,
            };
            let signature = guest::sign_invite_proof(&invite_key, &domain, &binding, grantee, true);
            let hello = v1::RelayHello {
                guest: Some(v1::GuestHello::default()),
                invite: Some(wire),
                invite_signature: signature.to_vec().into(),
                ..Default::default()
            };
            client
                .send(
                    &hs.write_message(&noise::encode_payload(&hello).unwrap())
                        .unwrap(),
                )
                .await
                .unwrap();
        };
        let accept = async {
            let mut first = vec![0; noise::MAX_MESSAGE + 34];
            let length = server.receive(&mut first).await.unwrap();
            guest_relay::accept_guest_first(
                &server,
                &first[..length],
                AcceptGuest {
                    network,
                    relay_key: &relay_key,
                    domain: &domain,
                    now_ms: time,
                    timeout: std::time::Duration::from_secs(2),
                    slots: &slots,
                },
            )
            .await
        };
        let (_, result) = tokio::join!(dial, accept);
        assert_eq!(result.is_ok(), mode == "valid", "{mode}");
    }
}
