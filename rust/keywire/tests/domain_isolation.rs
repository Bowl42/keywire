use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    guest::{self, Grantee},
    identity::{Domain, Keypair, Signer},
    limits::Limits,
    network::{Config, Network},
    proto::v1::{RecordPayload, TokenPayload},
    roster::{
        record,
        store::{MemoryStore, Roster},
    },
};
use std::{sync::Arc, time::Duration};

#[tokio::test]
async fn domains_isolate_rosters_tokens_and_invite_proofs() {
    let a = Domain::new("example.alpha").unwrap();
    let b = Domain::new("example.beta").unwrap();
    let root = Signer::from_seed(&[1; 32]);
    let network = a.network_id(&root.public());
    assert_ne!(network, b.network_id(&root.public()));
    assert_ne!(network, Domain::default().network_id(&root.public()));
    let node = Keypair::from_private([2; 32]);
    let genesis = record::sign(
        &root,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: node.public.to_vec().into(),
            subject_signing_key: root.public().to_vec().into(),
            node_id: vec![1; 16].into(),
            name: "owner".into(),
            ..Default::default()
        },
        a.as_str(),
    )
    .unwrap();
    let stamp = 1_800_000_000_000;
    let (roster, _) =
        Roster::open(network, a.as_str(), Arc::new(MemoryStore::default()), stamp).unwrap();
    assert!(
        roster
            .apply(std::slice::from_ref(&genesis), stamp)
            .unwrap()
            .results[0]
            .accepted
    );
    let (wrong, _) =
        Roster::open(network, b.as_str(), Arc::new(MemoryStore::default()), stamp).unwrap();
    let result = wrong.apply(&[genesis], stamp).unwrap();
    assert!(!result.results[0].accepted);
    assert_eq!(result.results[0].code, Some("signature"));
    let roster = Arc::new(roster);
    let chain = roster.snapshot().unwrap().credentials(&node.public, stamp);
    let invite_key = Signer::from_seed(&[3; 32]);
    for (kind, expiry, key, grantee, anonymous) in [
        (
            1,
            stamp + 3_600_000,
            invite_key.public().to_vec(),
            vec![],
            false,
        ),
        (2, 0, vec![], vec![9; 32], true),
    ] {
        let token = guest::sign_token(
            &TokenPayload {
                kind,
                node_id: vec![1; 16].into(),
                expires_ms: expiry,
                invite_key: key.into(),
                share_id: vec![1; 16].into(),
                grantee: grantee.into(),
                grant: b"grant".to_vec().into(),
                anonymous,
            },
            network,
            stamp,
            &a,
            &root,
            &chain,
            node.public,
        )
        .unwrap();
        assert!(guest::verify_token(&token, network, stamp, &a).is_ok());
        assert!(guest::verify_token(&token, network, stamp, &b).is_err());
    }
    let grantee = Grantee {
        id: [9; 32],
        anonymous: false,
    };
    let signature = guest::sign_invite_proof(&invite_key, &a, &[0; 32], grantee, false);
    assert!(guest::verify_invite_proof(
        &invite_key.public(),
        &signature,
        &a,
        &[0; 32],
        grantee,
        false
    ));
    assert!(!guest::verify_invite_proof(
        &invite_key.public(),
        &signature,
        &b,
        &[0; 32],
        grantee,
        false
    ));
    let config = |domain| Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "test".into(),
            network,
            keypair: node.clone(),
            features: 0,
            timeout: Duration::from_secs(2),
            loopback: None,
        },
        domain,
        roster: roster.clone(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    };
    let network = Network::new(config(a)).unwrap();
    assert!(Network::new(config(b)).is_err());
    network.close();
}
