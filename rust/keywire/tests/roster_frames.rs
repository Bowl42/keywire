use keywire::{
    proto::v1::{RosterRecords, RosterSummary, SignerDigest},
    roster::{
        FRAME_LIMIT, RECORD_LIMIT, decode_frame, decode_records, decode_summary, encode_frame,
        encode_records,
    },
};

#[test]
fn batches_round_trip_and_limits() {
    for n in [0, 1, 60, 61, RECORD_LIMIT] {
        let records = vec![vec![1; 100]; n];
        let wire = encode_records(&records).unwrap();
        let (decoded, consumed) = decode_records(&wire).unwrap();
        assert_eq!(decoded, records);
        assert_eq!(consumed, wire.len());
    }
    assert!(encode_records(&vec![vec![]; RECORD_LIMIT + 1]).is_err());
    assert!(encode_records(&[vec![0; FRAME_LIMIT + 1]]).is_err());
    let empty_more = encode_frame(&RosterRecords {
        records: vec![],
        more: true,
    })
    .unwrap();
    assert!(decode_records(&empty_more).is_err());
    assert!(decode_frame::<RosterRecords>(&[0, 1, 0, 1]).is_err());
}

#[test]
fn summaries_require_sorted_distinct_signers() {
    let digest = |n| SignerDigest {
        signer: vec![n; 32].into(),
        max_seq: 1,
        digest: vec![1; 32].into(),
    };
    let mut summary = RosterSummary {
        signers: vec![digest(1), digest(2)],
    };
    assert!(decode_summary(&encode_frame(&summary).unwrap()).is_ok());
    summary.signers.reverse();
    assert!(decode_summary(&encode_frame(&summary).unwrap()).is_err());
    summary.signers = vec![digest(1); 33];
    assert!(decode_summary(&encode_frame(&summary).unwrap()).is_err());
}

#[test]
fn network_id_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/roster/network_id.json"
    ))
    .unwrap();
    for v in vectors["cases"].as_array().unwrap() {
        let key: [u8; 32] = hex::decode(v["genesis_pub"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let actual =
            keywire::roster::network_id(&key, v["domain"].as_str().unwrap_or("keywire")).unwrap();
        assert_eq!(
            hex::encode(actual),
            v["network_id"].as_str().unwrap(),
            "{}",
            v["name"]
        );
    }
}

#[test]
fn name_vectors() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../testdata/vectors/roster/names.json")).unwrap();
    for (key, valid) in [("valid", true), ("invalid", false)] {
        for v in vectors[key].as_array().unwrap() {
            let bytes = hex::decode(v["hex"].as_str().unwrap()).unwrap();
            assert_eq!(keywire::roster::valid_name(&bytes), valid, "{v}");
        }
    }
}

#[test]
fn configurable_frame_limits() {
    use keywire::roster::{FrameCodec, FrameLimits};
    let codec = FrameCodec::new(FrameLimits {
        frame: 100,
        records: 2,
        batch: 1,
        signers: 1,
    })
    .unwrap();
    let input = vec![vec![1; 20], vec![2; 20]];
    let wire = codec.encode_records(&input).unwrap();
    assert_eq!(codec.decode_records(&wire).unwrap().0, input);
    assert!(codec.encode_records(&[vec![], vec![], vec![]]).is_err());
    assert!(codec.encode_records(&[vec![0; 101]]).is_err());
    assert!(
        FrameCodec::new(FrameLimits {
            batch: 0,
            ..FrameLimits::default()
        })
        .is_err()
    );
}

#[test]
fn sync_rejects_all_summary_and_batch_limit_cases() {
    let digest = |signer: u8, seq: u64| SignerDigest {
        signer: vec![signer; 32].into(),
        max_seq: seq,
        digest: vec![1; 32].into(),
    };
    let mut cases = vec![
        vec![digest(1, 0)],
        vec![digest(1, 1), digest(1, 1)],
        vec![digest(2, 1), digest(1, 1)],
    ];
    let mut short = digest(1, 1);
    short.signer = vec![1; 31].into();
    cases.push(vec![short]);
    let mut short = digest(1, 1);
    short.digest = vec![1; 31].into();
    cases.push(vec![short]);
    for signers in cases {
        assert!(decode_summary(&encode_frame(&RosterSummary { signers }).unwrap()).is_err());
    }
    let oversized = RosterRecords {
        records: vec![Vec::new().into(); 61],
        more: false,
    };
    assert!(decode_records(&encode_frame(&oversized).unwrap()).is_err());
    let mut wire = Vec::new();
    let batch = encode_frame(&RosterRecords {
        records: vec![Vec::new().into(); 60],
        more: true,
    })
    .unwrap();
    for _ in 0..35 {
        wire.extend_from_slice(&batch);
    }
    assert!(decode_records(&wire).is_err());
}
