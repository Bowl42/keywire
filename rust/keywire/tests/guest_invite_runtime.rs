use keywire::{
    guest::{self, Grantee},
    guest_invite_runtime::{self as runtime, Context, InviteGate},
    identity::{Domain, Signer},
    proto::{self, v1},
};
use serde::Deserialize;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Deserialize)]
struct Case {
    name: String,
    network: String,
    now_ms: i64,
    token: String,
}

#[tokio::test]
async fn valid_invite_is_redeemed_and_bound_to_guest() {
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/tokens.json")).unwrap();
    let case = cases.iter().find(|case| case.name == "invite").unwrap();
    let network = hex::decode(&case.network).unwrap().try_into().unwrap();
    let invite = hex::decode(&case.token).unwrap();
    let domain = Domain::default();
    let verified = guest::verify_token(&invite, network, case.now_ms, &domain).unwrap();
    let signer = Signer::from_seed(&[0; 32]);
    let grantee = Grantee {
        id: [7; 32],
        anonymous: true,
    };
    let binding = [3; 32];
    let (request, token) = guest::prepare_invite(&guest::PrepareInvite {
        invite: &invite,
        signer: &signer,
        serving: network,
        node_key: verified.node_key,
        grantee,
        binding: &binding,
        name_records: &[],
        data: &vec![7; guest::MAX_INVITE_DATA],
        now: case.now_ms,
        domain: &domain,
    })
    .unwrap();
    let wire: v1::Token = proto::decode(&invite).unwrap();
    let chain: Vec<Vec<u8>> = wire.chain.iter().map(|r| r.to_vec()).collect();
    let mut seed = [0; 32];
    seed[0] = 10;
    let owner = Signer::from_seed(&seed);
    let mut payload = token.payload.clone();
    payload.kind = 2;
    payload.expires_ms = 0;
    payload.invite_key = Default::default();
    payload.grantee = grantee.id.to_vec().into();
    payload.anonymous = true;
    let share = guest::sign_token(
        &payload,
        network,
        case.now_ms,
        &domain,
        &owner,
        &chain,
        verified.node_key,
    )
    .unwrap();
    let context = Context {
        serving: network,
        node: token.payload.node_id.as_ref().try_into().unwrap(),
        grantee,
        device: grantee.id,
        credentials: &[],
        binding: &binding,
        now_ms: case.now_ms,
        domain: &domain,
    };
    let gate = InviteGate::new(1).unwrap();
    let (mut client, server) = tokio::io::duplex(65536);
    let frame = guest::encode_frame(&request).unwrap();
    let expected = share.clone();
    let (reply, served) = tokio::join!(
        async {
            client.write_all(&frame).await.unwrap();
            let mut header = [0; 4];
            client.read_exact(&mut header).await.unwrap();
            let len = u32::from_be_bytes(header) as usize;
            let mut frame = header.to_vec();
            frame.resize(4 + len, 0);
            client.read_exact(&mut frame[4..]).await.unwrap();
            guest::decode_invite_frame::<v1::InviteAccepted>(&frame)
                .unwrap()
                .0
        },
        runtime::serve(
            server,
            &gate,
            &context,
            Duration::from_secs(2),
            move |request| async move {
                assert_eq!(request.grantee, grantee);
                assert_eq!(request.data, vec![7; guest::MAX_INVITE_DATA]);
                Ok(share)
            }
        )
    );
    served.unwrap();
    assert_eq!(
        guest::accept_invite_reply(&reply, &token, grantee, case.now_ms, &domain).unwrap(),
        expected
    );
}

#[tokio::test]
async fn invite_service_reports_authentication_and_application_refusals() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/tokens.json")).unwrap();
    let case = cases.iter().find(|case| case.name == "invite").unwrap();
    let network = hex::decode(&case.network).unwrap().try_into().unwrap();
    let invite = hex::decode(&case.token).unwrap();
    let domain = Domain::default();
    let token = guest::verify_token(&invite, network, case.now_ms, &domain).unwrap();
    let grantee = Grantee {
        id: [7; 32],
        anonymous: true,
    };
    let binding = [3; 32];
    let (request, _) = guest::prepare_invite(&guest::PrepareInvite {
        invite: &invite,
        signer: &Signer::from_seed(&[0; 32]),
        serving: network,
        node_key: token.node_key,
        grantee,
        binding: &binding,
        name_records: &[],
        data: b"data",
        now: case.now_ms,
        domain: &domain,
    })
    .unwrap();
    let node: [u8; 16] = token.payload.node_id.as_ref().try_into().unwrap();
    for scenario in [
        "replay",
        "wrong-key",
        "expired",
        "wrong-node",
        "app-refused",
        "app-busy",
        "bad-app-share",
    ] {
        let mut wire = request.clone();
        if scenario == "wrong-key" {
            wire.signature = vec![0; 64].into();
        }
        let other_binding = [4; 32];
        let context = Context {
            serving: network,
            node: if scenario == "wrong-node" {
                [0; 16]
            } else {
                node
            },
            grantee,
            device: grantee.id,
            credentials: &[],
            binding: if scenario == "replay" {
                &other_binding
            } else {
                &binding
            },
            now_ms: if scenario == "expired" {
                token.payload.expires_ms + 1
            } else {
                case.now_ms
            },
            domain: &domain,
        };
        let called = AtomicBool::new(false);
        let gate = InviteGate::new(1).unwrap();
        let (mut client, server) = tokio::io::duplex(65536);
        let frame = guest::encode_frame(&wire).unwrap();
        let (reply, served) = tokio::join!(
            async {
                client.write_all(&frame).await.unwrap();
                let mut header = [0; 4];
                client.read_exact(&mut header).await.unwrap();
                let len = u32::from_be_bytes(header) as usize;
                let mut frame = header.to_vec();
                frame.resize(4 + len, 0);
                client.read_exact(&mut frame[4..]).await.unwrap();
                guest::decode_invite_frame::<v1::InviteAccepted>(&frame)
                    .unwrap()
                    .0
            },
            runtime::serve(server, &gate, &context, Duration::from_secs(2), |_| {
                called.store(true, Ordering::SeqCst);
                async move {
                    match scenario {
                        "app-busy" => Err(runtime::AcceptError::Busy),
                        "bad-app-share" => Ok(vec![1]),
                        _ => Err(runtime::AcceptError::Refused),
                    }
                }
            })
        );
        served.unwrap();
        assert_eq!(
            reply.status,
            if scenario == "app-busy" { 3 } else { 2 },
            "{scenario}"
        );
        assert_eq!(
            called.load(Ordering::SeqCst),
            scenario.starts_with("app-") || scenario == "bad-app-share",
            "{scenario}"
        );
    }
}

#[tokio::test]
async fn oversized_frame_is_rejected_without_reading_body() {
    let (mut client, server) = tokio::io::duplex(16);
    let gate = InviteGate::new(1).unwrap();
    let domain = Domain::default();
    let binding = [0; 32];
    let context = Context {
        serving: [1; 32],
        node: [2; 16],
        grantee: Grantee {
            id: [3; 32],
            anonymous: true,
        },
        device: [3; 32],
        credentials: &[],
        binding: &binding,
        now_ms: 0,
        domain: &domain,
    };
    client.write_all(&65537_u32.to_be_bytes()).await.unwrap();
    let result = runtime::serve(server, &gate, &context, Duration::from_secs(1), |_| async {
        unreachable!()
    })
    .await;
    assert!(matches!(result, Err(runtime::Error::Decode)));
    let mut byte = [0];
    assert_eq!(client.read(&mut byte).await.unwrap(), 0);
}

#[tokio::test]
async fn excessive_name_records_reset_the_request_before_the_handler() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (mut client, server) = tokio::io::duplex(guest::MAX_FRAME);
    let gate = InviteGate::new(1).unwrap();
    let domain = Domain::default();
    let binding = [0; 32];
    let context = Context {
        serving: [1; 32],
        node: [2; 16],
        grantee: Grantee {
            id: [3; 32],
            anonymous: false,
        },
        device: [4; 32],
        credentials: &[],
        binding: &binding,
        now_ms: 0,
        domain: &domain,
    };
    let called = AtomicBool::new(false);
    let request = v1::InviteAccept {
        name_records: vec![vec![1; 1536].into(); guest::MAX_NAME_RECORDS + 1],
        ..Default::default()
    };
    client
        .write_all(&guest::encode_frame(&request).unwrap())
        .await
        .unwrap();
    let result = runtime::serve(server, &gate, &context, Duration::from_secs(1), |_| {
        called.store(true, Ordering::SeqCst);
        async { unreachable!() }
    })
    .await;
    assert!(matches!(result, Err(runtime::Error::Decode)));
    assert!(!called.load(Ordering::SeqCst));
    let mut byte = [0];
    assert_eq!(client.read(&mut byte).await.unwrap(), 0);
}

#[tokio::test]
async fn guest_name_proofs_are_verified_before_inviting_the_application() {
    use keywire::roster::record;
    use std::sync::{Arc, Mutex};

    #[derive(Deserialize)]
    struct Hello {
        name: String,
        guest_hello: String,
    }

    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/tokens.json")).unwrap();
    let case = cases.iter().find(|case| case.name == "invite").unwrap();
    let serving = hex::decode(&case.network).unwrap().try_into().unwrap();
    let invite = hex::decode(&case.token).unwrap();
    let domain = Domain::default();
    let token = guest::verify_token(&invite, serving, case.now_ms, &domain).unwrap();
    let hellos: Vec<Hello> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/hello.json")).unwrap();
    let hello = hellos
        .iter()
        .find(|hello| hello.name == "valid-share")
        .unwrap();
    let hello = guest::decode_hello(&hex::decode(&hello.guest_hello).unwrap()).unwrap();
    let network = hello.network.as_ref().try_into().unwrap();
    let credentials: Vec<Vec<u8>> = hello.records.iter().map(|record| record.to_vec()).collect();
    let grantee = Grantee {
        id: network,
        anonymous: false,
    };
    let binding = [3; 32];
    let mut name_seed = [0; 32];
    name_seed[0] = 20;
    let name_signer = Signer::from_seed(&name_seed);
    let name_record = record::sign(
        &name_signer,
        &network,
        &v1::RecordPayload {
            kind: 6,
            seq: case.now_ms as u64,
            name: "Guest network".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let mut forged = name_record.clone();
    forged[40] ^= 1;
    let mut other_network = network;
    other_network[0] ^= 1;
    let foreign = record::sign(
        &name_signer,
        &other_network,
        &v1::RecordPayload {
            kind: 6,
            seq: case.now_ms as u64,
            name: "Other network".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let wire: v1::Token = proto::decode(&invite).unwrap();
    let chain: Vec<Vec<u8>> = wire.chain.iter().map(|record| record.to_vec()).collect();
    let mut owner_seed = [0; 32];
    owner_seed[0] = 10;
    let owner = Signer::from_seed(&owner_seed);
    let mut payload = token.payload.clone();
    payload.kind = 2;
    payload.expires_ms = 0;
    payload.invite_key = Default::default();
    payload.grantee = network.to_vec().into();
    let share = guest::sign_token(
        &payload,
        serving,
        case.now_ms,
        &domain,
        &owner,
        &chain,
        token.node_key,
    )
    .unwrap();
    let signer = Signer::from_seed(&[0; 32]);
    for (records, expected) in [
        (vec![name_record], Some(Some("Guest network"))),
        (vec![], Some(None)),
        (vec![foreign], None),
        (vec![forged], None),
    ] {
        let (request, _) = guest::prepare_invite(&guest::PrepareInvite {
            invite: &invite,
            signer: &signer,
            serving,
            node_key: token.node_key,
            grantee,
            binding: &binding,
            name_records: &records,
            data: b"data",
            now: case.now_ms,
            domain: &domain,
        })
        .unwrap();
        let context = Context {
            serving,
            node: token.payload.node_id.as_ref().try_into().unwrap(),
            grantee,
            device: [4; 32],
            credentials: &credentials,
            binding: &binding,
            now_ms: case.now_ms,
            domain: &domain,
        };
        let observed = Arc::new(Mutex::new(Vec::new()));
        let captured = observed.clone();
        let (mut client, server) = tokio::io::duplex(guest::MAX_FRAME);
        client
            .write_all(&guest::encode_frame(&request).unwrap())
            .await
            .unwrap();
        let returned_share = share.clone();
        let server_result = runtime::serve(
            server,
            &InviteGate::new(1).unwrap(),
            &context,
            Duration::from_secs(1),
            move |request| async move {
                captured.lock().unwrap().push(request.network_name);
                Ok(returned_share)
            },
        )
        .await;
        server_result.unwrap();
        let mut header = [0; 4];
        client.read_exact(&mut header).await.unwrap();
        let size = u32::from_be_bytes(header) as usize;
        assert!(size <= guest::MAX_FRAME);
        let mut frame = header.to_vec();
        frame.resize(4 + size, 0);
        client.read_exact(&mut frame[4..]).await.unwrap();
        let reply = guest::decode_invite_frame::<v1::InviteAccepted>(&frame)
            .unwrap()
            .0;
        let names = observed.lock().unwrap();
        match expected {
            Some(name) => {
                assert_eq!(reply.status, 1);
                assert_eq!(names.as_slice(), &[name.map(str::to_owned)]);
            }
            None => {
                assert_eq!(reply.status, 2);
                assert!(names.is_empty());
            }
        }
    }
}

#[test]
fn relay_invite_proof_is_bound_to_guest_and_relay_transcript() {
    use keywire::guest_relay;
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/tokens.json")).unwrap();
    let case = cases.iter().find(|case| case.name == "invite").unwrap();
    let network = hex::decode(&case.network).unwrap().try_into().unwrap();
    let invite = hex::decode(&case.token).unwrap();
    let wire: v1::Token = proto::decode(&invite).unwrap();
    let key = [7; 32];
    let grantee = Grantee {
        id: key,
        anonymous: true,
    };
    let signer = Signer::from_seed(&[0; 32]);
    let binding = [11; 32];
    let signature = guest::sign_invite_proof(&signer, &Domain::default(), &binding, grantee, true);
    let hello = v1::RelayHello {
        guest: Some(v1::GuestHello::default()),
        invite: Some(wire),
        invite_signature: signature.to_vec().into(),
        ..Default::default()
    };
    let accepted = guest_relay::admit_guest(
        &hello,
        network,
        key,
        &binding,
        case.now_ms,
        &Domain::default(),
    )
    .unwrap();
    assert!(accepted.share.is_none());
    assert_eq!(accepted.grantee, grantee);
    assert!(
        guest_relay::admit_guest(
            &hello,
            network,
            key,
            &[12; 32],
            case.now_ms,
            &Domain::default()
        )
        .is_err()
    );
    assert!(
        guest_relay::admit_guest(
            &hello,
            network,
            [8; 32],
            &binding,
            case.now_ms,
            &Domain::default()
        )
        .is_err()
    );
}
