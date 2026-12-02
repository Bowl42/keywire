use keywire::compress::Decoder;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[test]
fn blocks() {
    let root: Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/compress/blocks.json"
    ))
    .unwrap();
    for case in root["vectors"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let wire = hex::decode(case["wire"].as_str().unwrap()).unwrap();
        let mut decoder = Decoder::new();
        let mut output = Vec::new();
        let mut offset = 0;
        let mut refused = false;
        while offset < wire.len() {
            match decoder.decode_block(&wire[offset..]) {
                Ok((block, n)) => {
                    output.extend_from_slice(&block);
                    offset += n;
                }
                Err(_) => {
                    refused = true;
                    break;
                }
            }
        }
        assert_eq!(
            refused,
            case["refused"].as_bool().unwrap_or(false),
            "{name}"
        );
        if let Some(data) = case["data"].as_str() {
            let expected = hex::decode(data).unwrap();
            if refused {
                assert!(expected.starts_with(&output), "{name}");
            } else {
                assert_eq!(output, expected, "{name}");
            }
        }
        if let Some(hash) = case["data_sha256"].as_str() {
            assert_eq!(hex::encode(Sha256::digest(&output)), hash, "{name}");
        }
        if let Some(len) = case["data_len"].as_u64() {
            if refused {
                assert!(output.len() as u64 <= len, "{name}");
            } else {
                assert_eq!(output.len() as u64, len, "{name}");
            }
        }
    }
}

#[test]
fn encoder_vectors_decode() {
    let root: Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/compress/encode.json"
    ))
    .unwrap();
    for case in root["cases"].as_array().unwrap() {
        let mut decoder = Decoder::new();
        for (block, message) in case["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .zip(case["messages"].as_array().unwrap())
        {
            let block = hex::decode(block.as_str().unwrap()).unwrap();
            let (data, consumed) = decoder.decode_block(&block).unwrap();
            assert_eq!(consumed, block.len());
            assert_eq!(
                data,
                hex::decode(message.as_str().unwrap()).unwrap(),
                "{}",
                case["name"]
            );
        }
    }
}

#[test]
fn encoder_vectors_match() {
    use keywire::compress::Encoder;
    let root: Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/compress/encode.json"
    ))
    .unwrap();
    for case in root["cases"].as_array().unwrap() {
        let mut encoder = Encoder::new();
        let mut history = Vec::new();
        let resets = case["resets"].as_array();
        let fast = case["fast"].as_array();
        for (i, (block, message)) in case["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .zip(case["messages"].as_array().unwrap())
            .enumerate()
        {
            if resets.is_some_and(|r| r.iter().any(|v| v.as_u64() == Some(i as u64))) {
                encoder.reset(&history);
            }
            let data = hex::decode(message.as_str().unwrap()).unwrap();
            let actual = if fast.is_some_and(|r| r.iter().any(|v| v.as_u64() == Some(i as u64))) {
                encoder.encode_block_fast(&data)
            } else {
                encoder.encode_block(&data)
            }
            .unwrap();
            assert_eq!(
                actual,
                hex::decode(block.as_str().unwrap()).unwrap(),
                "{} block {i}",
                case["name"]
            );
            history.extend_from_slice(&data);
        }
    }
}

#[tokio::test]
async fn blocks_stream_like_go_reader() {
    use keywire::compress::Reader;
    let root: Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/compress/blocks.json"
    ))
    .unwrap();
    for case in root["vectors"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let wire = hex::decode(case["wire"].as_str().unwrap()).unwrap();
        let mut reader = Reader::new(wire.as_slice());
        let mut output = Vec::new();
        let mut chunk = [0; 1024];
        let mut why = None;
        let refused = loop {
            match reader.read(&mut chunk).await {
                Ok(0) => break false,
                Ok(n) => output.extend_from_slice(&chunk[..n]),
                Err(keywire::compress::ReadError::Corrupt(keywire::compress::Error::Corrupt(
                    reason,
                ))) => {
                    why = Some(reason);
                    break true;
                }
                Err(e) => panic!("unexpected error for {name}: {e}"),
            }
        };
        assert_eq!(why, case["why"].as_str(), "{name}");
        assert_eq!(
            refused,
            case["refused"].as_bool().unwrap_or(false),
            "{name}"
        );
        if let Some(data) = case["data"].as_str() {
            assert_eq!(output, hex::decode(data).unwrap(), "{name}");
        }
        if let Some(len) = case["data_len"].as_u64() {
            assert_eq!(output.len() as u64, len, "{name}");
        }
        if let Some(hash) = case["data_sha256"].as_str() {
            assert_eq!(hex::encode(Sha256::digest(&output)), hash, "{name}");
        }
    }
}
