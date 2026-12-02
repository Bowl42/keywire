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
        data: b"data",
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
                assert_eq!(request.data, b"data");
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
