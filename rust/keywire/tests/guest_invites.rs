use keywire::{
    guest::{self, Grantee, InviteContext, InviteResultError, PrepareInvite},
    identity::{Domain, Signer},
    proto::{self, v1},
};
use prost::Message;
use serde::Deserialize;
#[derive(Deserialize)]
struct Case {
    name: String,
    network: String,
    now_ms: i64,
    token: String,
}
fn bytes(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}
#[test]
fn invite_exchange_and_anonymous_share() {
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/tokens.json")).unwrap();
    let case = cases.iter().find(|c| c.name == "invite").unwrap();
    let network = bytes(&case.network).try_into().unwrap();
    let invite = bytes(&case.token);
    let domain = Domain::default();
    let verified = guest::verify_token(&invite, network, case.now_ms, &domain).unwrap();
    let signer = Signer::from_seed(&[0; 32]);
    let grantee = Grantee {
        id: [7; 32],
        anonymous: true,
    };
    let binding = [3; 32];
    let prepare = PrepareInvite {
        invite: &invite,
        signer: &signer,
        serving: network,
        node_key: verified.node_key,
        grantee,
        binding: &binding,
        name_records: &[],
        data: b"hello",
        now: case.now_ms,
        domain: &domain,
    };
    let (request, invite_token) = guest::prepare_invite(&prepare).unwrap();
    let context = InviteContext {
        serving: network,
        node: invite_token.payload.node_id.as_ref().try_into().unwrap(),
        grantee,
        credentials: &[],
        binding: &binding,
        now: case.now_ms,
        domain: &domain,
    };
    assert!(guest::validate_invite(&request, &context).is_ok());
    let frame = guest::encode_frame(&request).unwrap();
    let (decoded, used): (v1::InviteAccept, _) = guest::decode_invite_frame(&frame).unwrap();
    assert_eq!(used, frame.len());
    assert_eq!(request, decoded);
    let mut wrong = request.clone();
    wrong.signature = vec![0; 64].into();
    assert!(guest::validate_invite(&wrong, &context).is_err());
    wrong = request.clone();
    wrong.data = vec![0; 1025].into();
    assert!(guest::validate_invite(&wrong, &context).is_err());
    wrong = request.clone();
    wrong.name_records = vec![vec![0; 98].into()];
    assert!(guest::validate_invite(&wrong, &context).is_err());
    let wire: v1::Token = proto::decode(&invite).unwrap();
    let chain: Vec<Vec<u8>> = wire.chain.iter().map(|r| r.to_vec()).collect();
    let mut seed = [0; 32];
    seed[0] = 10;
    let owner = Signer::from_seed(&seed);
    let mut payload = invite_token.payload.clone();
    payload.kind = 2;
    payload.expires_ms = 0;
    payload.invite_key = Default::default();
    payload.grantee = grantee.id.to_vec().into();
    payload.anonymous = true;
    let encoded = guest::sign_token(
        &payload,
        network,
        case.now_ms,
        &domain,
        &owner,
        &chain,
        verified.node_key,
    )
    .unwrap();
    let share: v1::Token = proto::decode(&encoded).unwrap();
    let mut wrong_kind = request.clone();
    wrong_kind.invite = Some(share.clone());
    assert!(guest::validate_invite(&wrong_kind, &context).is_err());
    let reply = v1::InviteAccepted {
        status: 1,
        share: Some(share.clone()),
    };
    assert_eq!(
        guest::accept_invite_reply(&reply, &invite_token, grantee, case.now_ms, &domain).unwrap(),
        encoded
    );
    let hello = v1::GuestHello {
        share: Some(share),
        ..Default::default()
    };
    assert!(
        guest::admit_hello(
            &hello,
            network,
            context.node,
            grantee.id,
            case.now_ms,
            &domain,
            true
        )
        .is_ok()
    );
    assert!(
        guest::admit_hello(
            &hello,
            network,
            context.node,
            [8; 32],
            case.now_ms,
            &domain,
            false
        )
        .is_err()
    );
    assert_eq!(
        guest::accept_invite_reply(
            &v1::InviteAccepted {
                status: 3,
                share: None
            },
            &invite_token,
            grantee,
            case.now_ms,
            &domain
        ),
        Err(InviteResultError::Busy)
    );
    assert!(
        guest::accept_invite_reply(
            &v1::InviteAccepted {
                status: 1,
                share: None
            },
            &invite_token,
            grantee,
            case.now_ms,
            &domain
        )
        .is_err()
    );
    let wrong_signer = Signer::from_seed(&[9; 32]);
    assert!(
        guest::prepare_invite(&PrepareInvite {
            signer: &wrong_signer,
            ..prepare
        })
        .is_err()
    );
}

#[test]
fn invite_data_and_binding_are_checked_for_anonymous_and_network_guests() {
    #[derive(Deserialize)]
    struct Hello {
        name: String,
        guest_hello: String,
    }
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/tokens.json")).unwrap();
    let case = cases.iter().find(|case| case.name == "invite").unwrap();
    let serving = bytes(&case.network).try_into().unwrap();
    let invite = bytes(&case.token);
    let domain = Domain::default();
    let token = guest::verify_token(&invite, serving, case.now_ms, &domain).unwrap();
    let hellos: Vec<Hello> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/hello.json")).unwrap();
    let hello = guest::decode_hello(&bytes(
        &hellos
            .iter()
            .find(|hello| hello.name == "valid-share")
            .unwrap()
            .guest_hello,
    ))
    .unwrap();
    let credentials: Vec<Vec<u8>> = hello.records.iter().map(|record| record.to_vec()).collect();
    let binding = [3; 32];
    let signer = Signer::from_seed(&[0; 32]);
    for anonymous in [false, true] {
        let grantee = Grantee {
            id: if anonymous {
                [7; 32]
            } else {
                hello.network.as_ref().try_into().unwrap()
            },
            anonymous,
        };
        let context = InviteContext {
            serving,
            node: token.payload.node_id.as_ref().try_into().unwrap(),
            grantee,
            credentials: if anonymous { &[] } else { &credentials },
            binding: &binding,
            now: case.now_ms,
            domain: &domain,
        };
        for size in [0, 4, guest::MAX_INVITE_DATA, guest::MAX_INVITE_DATA + 1] {
            let data = vec![7; size];
            let prepared = guest::prepare_invite(&PrepareInvite {
                invite: &invite,
                signer: &signer,
                serving,
                node_key: token.node_key,
                grantee,
                binding: &binding,
                name_records: &[],
                data: &data,
                now: case.now_ms,
                domain: &domain,
            });
            if size > guest::MAX_INVITE_DATA {
                assert!(prepared.is_err());
                continue;
            }
            let (request, _) = prepared.unwrap();
            assert_eq!(request.data.as_ref(), data);
            assert!(guest::validate_invite(&request, &context).is_ok());
            let wrong = [4; 32];
            assert!(
                guest::validate_invite(
                    &request,
                    &InviteContext {
                        binding: &wrong,
                        ..context
                    }
                )
                .is_err()
            );
        }
    }
}
#[test]
fn invite_closed_frames_refuse_unknown_and_excess_repeated_fields() {
    let request = v1::InviteAccept {
        name_records: vec![vec![1; 98].into(); 5],
        ..Default::default()
    };
    let frame = guest::encode_frame(&request).unwrap();
    assert!(guest::decode_invite_frame::<v1::InviteAccept>(&frame).is_err());
    let mut body = v1::InviteAccept::default().encode_to_vec();
    body.extend_from_slice(&[0x28, 1]);
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend(body);
    assert!(guest::decode_invite_frame::<v1::InviteAccept>(&frame).is_err());
}

#[test]
fn network_name_proof_is_bound_to_guest_network() {
    use keywire::roster::record;
    #[derive(Deserialize)]
    struct Hello {
        name: String,
        guest_hello: String,
        now_ms: i64,
    }
    let hellos: Vec<Hello> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/hello.json")).unwrap();
    let c = hellos.iter().find(|v| v.name == "valid-share").unwrap();
    let hello = guest::decode_hello(&bytes(&c.guest_hello)).unwrap();
    let network: [u8; 32] = hello.network.as_ref().try_into().unwrap();
    let credentials: Vec<Vec<u8>> = hello.records.iter().map(|r| r.to_vec()).collect();
    let mut seed = [0; 32];
    seed[0] = 20;
    let signer = Signer::from_seed(&seed);
    let payload = v1::RecordPayload {
        kind: 6,
        seq: c.now_ms as u64,
        name: "Guest network".into(),
        ..Default::default()
    };
    let name = record::sign(&signer, &network, &payload, "keywire").unwrap();
    assert_eq!(
        guest::proven_name(
            network,
            &credentials,
            std::slice::from_ref(&name),
            c.now_ms,
            &Domain::default()
        )
        .unwrap(),
        "Guest network"
    );
    assert!(
        guest::proven_name(
            [9; 32],
            &credentials,
            std::slice::from_ref(&name),
            c.now_ms,
            &Domain::default()
        )
        .is_err()
    );
    let mut forged = name;
    forged[40] ^= 1;
    assert!(
        guest::proven_name(
            network,
            &credentials,
            &[forged],
            c.now_ms,
            &Domain::default()
        )
        .is_err()
    );
    assert!(guest::proven_name(network, &credentials, &[], c.now_ms, &Domain::default()).is_err());
    assert!(
        guest::proven_name(
            network,
            &credentials,
            &vec![vec![0; 98]; 5],
            c.now_ms,
            &Domain::default()
        )
        .is_err()
    );
}
