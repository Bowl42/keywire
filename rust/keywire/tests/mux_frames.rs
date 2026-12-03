use keywire::mux::{Frame, decode_frame, encode_frame};
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    valid: Vec<Valid>,
    malformed: Vec<Malformed>,
}
#[derive(Deserialize)]
struct Valid {
    hex: String,
    #[serde(rename = "type")]
    kind: u8,
    stream: u64,
    #[serde(default)]
    n: u64,
    data: Option<String>,
}
#[derive(Deserialize)]
struct Malformed {
    hex: String,
    why: String,
}

#[test]
fn frame_vectors() {
    let vectors: Vectors =
        serde_json::from_str(include_str!("../../../testdata/vectors/mux/frames.json")).unwrap();
    for v in vectors.valid {
        let bytes = hex::decode(&v.hex).unwrap();
        let (frame, rest) = decode_frame(&bytes).unwrap();
        let data = v.data.as_deref().map(|s| hex::decode(s).unwrap());
        let expected = match v.kind {
            0 => Frame::Data {
                stream: v.stream,
                data: data.as_deref().unwrap(),
            },
            1 => Frame::Open { stream: v.stream },
            2 => Frame::Window {
                stream: v.stream,
                increment: v.n,
            },
            3 => Frame::Close { stream: v.stream },
            4 => Frame::Reset {
                stream: v.stream,
                code: v.n,
            },
            5 => Frame::Ping(data.as_deref().unwrap().try_into().unwrap()),
            6 => Frame::Pong(data.as_deref().unwrap().try_into().unwrap()),
            7 => Frame::GoAway,
            _ => unreachable!(),
        };
        assert_eq!(frame, expected, "{}", v.hex);
        assert!(rest.is_empty());
        assert_eq!(encode_frame(&frame).unwrap(), bytes);
    }
    for v in vectors.malformed {
        let bytes = hex::decode(&v.hex).unwrap();
        let mut rest = bytes.as_slice();
        let mut refused = false;
        while !rest.is_empty() {
            match decode_frame(rest) {
                Ok((_, tail)) => rest = tail,
                Err(_) => {
                    refused = true;
                    break;
                }
            }
        }
        assert!(refused, "{}: {}", v.hex, v.why);
    }
}

#[test]
fn record_bounds_and_concatenation() {
    use keywire::mux::{MAX_RECORD, RecordFrames};
    assert!(RecordFrames::new(&[]).is_err());
    assert!(RecordFrames::new(&vec![0; MAX_RECORD + 1]).is_err());
    let record = [1, 1, 3, 1, 255];
    let mut frames = RecordFrames::new(&record).unwrap();
    assert_eq!(frames.next().unwrap().unwrap(), Frame::Open { stream: 1 });
    assert_eq!(frames.next().unwrap().unwrap(), Frame::Close { stream: 1 });
    assert!(frames.next().unwrap().is_err());
    assert!(frames.next().is_none());
}

#[test]
fn outgoing_limits() {
    use keywire::mux::{MAX_RECORD, MAX_VARINT};
    assert!(
        encode_frame(&Frame::Reset {
            stream: 1,
            code: MAX_VARINT + 1
        })
        .is_err()
    );
    assert!(encode_frame(&Frame::Open { stream: 0 }).is_err());
    assert!(
        encode_frame(&Frame::Window {
            stream: 0,
            increment: 0
        })
        .is_err()
    );
    let data = vec![0; MAX_RECORD];
    assert!(
        encode_frame(&Frame::Data {
            stream: 1,
            data: &data
        })
        .is_err()
    );
}

#[test]
fn malformed_go_frame_cases_are_refused() {
    let cases: &[&[u8]] = &[
        &[],
        &[0],
        &[5, 0, 1, 2],
        &[5, 1, 0, 0, 0, 0, 0, 0, 0],
        &[0, 0, 1, b'x'],
        &[0, 1, 5, b'x'],
        &[1, 0],
        &[4, 0, 1],
        &[2, 1],
        &[99, 1],
    ];
    for wire in cases {
        assert!(decode_frame(wire).is_err(), "accepted {wire:?}");
    }
}
