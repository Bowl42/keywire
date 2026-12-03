use keywire::roster::record;
use prost::Message;

// Decode Go's QuoteToASCII format, keeping byte and Unicode escapes distinct.
fn corpus_bytes(file: &str) -> Vec<u8> {
    let quoted = file
        .strip_prefix("go test fuzz v1\n[]byte(\"")
        .and_then(|s| s.strip_suffix("\")\n"))
        .unwrap();
    let mut chars = quoted.chars();
    let mut bytes = Vec::with_capacity(quoted.len());
    while let Some(c) = chars.next() {
        if c != '\\' {
            assert!(c.is_ascii());
            bytes.push(c as u8);
            continue;
        }
        let escape = chars.next().unwrap();
        let digits = match escape {
            'x' => 2,
            'u' => 4,
            'U' => 8,
            'a' => {
                bytes.push(7);
                continue;
            }
            'b' => {
                bytes.push(8);
                continue;
            }
            'f' => {
                bytes.push(12);
                continue;
            }
            'n' => {
                bytes.push(b'\n');
                continue;
            }
            'r' => {
                bytes.push(b'\r');
                continue;
            }
            't' => {
                bytes.push(b'\t');
                continue;
            }
            'v' => {
                bytes.push(11);
                continue;
            }
            '\\' | '"' => {
                bytes.push(escape as u8);
                continue;
            }
            _ => panic!("unexpected corpus escape"),
        };
        let mut value = 0u32;
        for _ in 0..digits {
            value = value * 16 + chars.next().unwrap().to_digit(16).unwrap();
        }
        if escape == 'x' {
            bytes.push(value as u8);
        } else {
            let mut buf = [0; 4];
            bytes.extend_from_slice(
                char::from_u32(value)
                    .unwrap()
                    .encode_utf8(&mut buf)
                    .as_bytes(),
            );
        }
    }
    bytes
}

#[test]
fn roster_scan_go_fuzz_seeds_are_canonical_or_refused() {
    let valid = [
        include_str!("../../../go/internal/roster/testdata/fuzz/FuzzScan/RECORD_KIND_MEMBER"),
        include_str!("../../../go/internal/roster/testdata/fuzz/FuzzScan/RECORD_KIND_REVOKE"),
        include_str!("../../../go/internal/roster/testdata/fuzz/FuzzScan/RECORD_KIND_OWNER_ADD"),
        include_str!("../../../go/internal/roster/testdata/fuzz/FuzzScan/RECORD_KIND_OWNER_REMOVE"),
        include_str!("../../../go/internal/roster/testdata/fuzz/FuzzScan/RECORD_KIND_NODE"),
        include_str!("../../../go/internal/roster/testdata/fuzz/FuzzScan/RECORD_KIND_NETWORK"),
    ];
    let signer = keywire::identity::Signer::from_seed(&[9; 32]);
    let network = [3; 32];
    for seed in valid {
        let bytes = corpus_bytes(seed);
        let payload = record::scan(&bytes).unwrap();
        assert_eq!(payload.encode_to_vec(), bytes);
        let envelope = record::sign(&signer, &network, &payload, "keywire").unwrap();
        assert_eq!(
            record::parse(&envelope, &network, "keywire")
                .unwrap()
                .payload,
            payload
        );
    }
    assert_eq!(record::next_seq(42, 40), 43);
    assert_eq!(record::next_seq(42, 80), 80);
    let mut missing = record::scan(&corpus_bytes(valid[0])).unwrap();
    missing.name.clear();
    assert_eq!(
        record::sign(&signer, &network, &missing, "keywire")
            .unwrap_err()
            .code(),
        "field_missing"
    );
    for seed in [
        include_str!("../../../go/internal/roster/testdata/fuzz/FuzzScan/non-minimal"),
        include_str!("../../../go/internal/roster/testdata/fuzz/FuzzScan/truncated"),
    ] {
        assert!(record::scan(&corpus_bytes(seed)).is_err());
    }
}
