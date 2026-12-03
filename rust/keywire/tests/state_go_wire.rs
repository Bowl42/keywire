//! Wire-level cases ported from the Go statewire and State tests.
use keywire::{
    proto::state::{self, envelope::Body},
    state::{
        limits::{Limits, SharedLimits, frame_bound},
        wire::{self, Counts},
    },
};
use prost::Message;
use std::io::Cursor;

const COUNTS: Counts = Counts {
    page_entries: 4,
    max_collections: 2,
};
fn env(body: Body) -> state::Envelope {
    state::Envelope {
        version: 1,
        body: Some(body),
    }
}
fn framed(env: &state::Envelope) -> Vec<u8> {
    let mut out = Vec::new();
    wire::write(&mut out, env, 8 << 20).unwrap();
    out
}

#[test]
fn heads_stop_at_each_kind_of_payload() {
    let payload = vec![1; 1000];
    let id = vec![7; 16];
    let cases = [
        (
            Body::Command(state::Command {
                id: id.clone().into(),
                name: "put".into(),
                payload: payload.clone().into(),
            }),
            wire::BODY_COMMAND,
            "put",
            id.clone(),
            1000,
        ),
        (
            Body::Command(state::Command {
                id: id.clone().into(),
                name: "put".into(),
                payload: Default::default(),
            }),
            wire::BODY_COMMAND,
            "put",
            id.clone(),
            0,
        ),
        (
            Body::Command(state::Command {
                id: id.clone().into(),
                name: String::new(),
                payload: payload.clone().into(),
            }),
            wire::BODY_COMMAND,
            "",
            id,
            1000,
        ),
        (
            Body::Query(state::Query {
                name: "sum".into(),
                args: payload.clone().into(),
            }),
            wire::BODY_QUERY,
            "sum",
            vec![],
            1000,
        ),
        (
            Body::Query(state::Query {
                name: "sum".into(),
                args: Default::default(),
            }),
            wire::BODY_QUERY,
            "sum",
            vec![],
            0,
        ),
        (
            Body::Query(state::Query::default()),
            wire::BODY_QUERY,
            "",
            vec![],
            0,
        ),
        (
            Body::OpenChannel(state::OpenChannel {
                name: "channel".into(),
                payload: payload.into(),
            }),
            wire::BODY_OPEN_CHANNEL,
            "channel",
            vec![],
            1000,
        ),
        (
            Body::OpenChannel(state::OpenChannel {
                name: "channel".into(),
                payload: Default::default(),
            }),
            wire::BODY_OPEN_CHANNEL,
            "channel",
            vec![],
            0,
        ),
    ];
    for (body, field, name, id, size) in cases {
        let original = env(body);
        let bytes = framed(&original);
        let mut reader = Cursor::new(&bytes);
        let head = wire::read_head(&mut reader, 8 << 20, 64, COUNTS).unwrap();
        assert!(head.deferred());
        assert_eq!(
            (
                head.body,
                head.name.as_str(),
                head.id.as_slice(),
                head.payload
            ),
            (field, name, id.as_slice(), size)
        );
        assert_eq!(head.rest().unwrap(), original);
        assert_eq!(reader.position(), bytes.len() as u64);
        let mut reader = Cursor::new(&bytes);
        let head = wire::read_head(&mut reader, 8 << 20, 64, COUNTS).unwrap();
        drop(head);
        assert_eq!(reader.position() as usize, bytes.len() - size);
    }
}

#[test]
fn framing_round_trip_and_refuses_oversized_before_writing() {
    let messages = [
        env(Body::Subscribe(state::Subscribe {
            collection: "x".into(),
            cursor: None,
        })),
        state::Envelope {
            version: 0,
            body: Some(Body::ChannelMessage(state::ChannelMessage {
                data: vec![3; 100].into(),
            })),
        },
    ];
    let mut buf = Vec::new();
    for m in &messages {
        wire::write(&mut buf, m, 4096).unwrap();
    }
    let before = buf.len();
    let oversized = env(Body::ChannelMessage(state::ChannelMessage {
        data: vec![3; 4096].into(),
    }));
    assert!(matches!(
        wire::write(&mut buf, &oversized, 4096),
        Err(wire::Error::Frame)
    ));
    assert_eq!(buf.len(), before);
    let mut r = Cursor::new(&buf);
    for m in &messages {
        assert_eq!(wire::read(&mut r, 4096, COUNTS).unwrap().0, *m);
    }
    assert!(matches!(
        wire::read(&mut r, 4096, COUNTS),
        Err(wire::Error::Eof)
    ));
    let mut r = Cursor::new(&buf[..buf.len() - 1]);
    wire::read(&mut r, 4096, COUNTS).unwrap();
    assert!(
        matches!(wire::read(&mut r, 4096, COUNTS), Err(wire::Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof)
    );
}

#[test]
fn derived_bound_covers_largest_messages() {
    let configs = [
        Limits::default(),
        Limits {
            max_name: 1,
            max_value: 1,
            max_payload: 1,
            page_entries: 3,
            page_bytes: 1024,
            max_query_args: 1,
            max_query_result: 1,
            max_channel_message: 1,
            max_collections: 2,
            ..Limits::default()
        },
    ];
    for config in configs {
        let l = config.with_defaults().unwrap();
        let shared = SharedLimits {
            max_id: l.max_name,
            max_value: l.max_value,
            ..SharedLimits::default()
        };
        let bound = frame_bound(l, &[shared]).unwrap();
        let name = "n".repeat(l.max_name as usize);
        let epoch = vec![0; 16];
        let per = (l.page_bytes / l.page_entries).max(1) as usize;
        let row = state::Row {
            id: "i".repeat(per.min(l.max_name as usize)),
            version: u64::MAX,
            data: vec![0; per.saturating_sub(l.max_name as usize)].into(),
            deleted: true,
        };
        let cursor = state::Cursor {
            epoch: epoch.clone().into(),
            seq: u64::MAX,
        };
        let rows = state::RowBatch {
            reset: true,
            rows: vec![row; l.page_entries as usize],
            cursor: Some(cursor.clone()),
            synced: true,
            more: true,
        };
        let one = state::RowBatch {
            reset: true,
            rows: vec![state::Row {
                id: name.clone(),
                version: u64::MAX,
                data: vec![0; l.max_value as usize].into(),
                deleted: true,
            }],
            cursor: Some(cursor),
            synced: true,
            more: true,
        };
        let mut entries = vec![Default::default(); l.page_entries as usize - 1];
        entries.push(vec![0; l.page_bytes as usize].into());
        let log = state::LogBatch {
            reset: true,
            epoch: epoch.clone().into(),
            offset: u64::MAX,
            entries,
            synced: false,
        };
        let summary = state::SyncSummary {
            collections: vec![
                state::CollectionDigests {
                    collection: name.clone(),
                    buckets: vec![vec![0; 32].into(); 16]
                };
                l.max_collections as usize
            ],
        };
        let bodies = vec![
            Body::Rows(rows),
            Body::Rows(one),
            Body::Log(log),
            Body::Log(state::LogBatch {
                reset: true,
                epoch: epoch.clone().into(),
                offset: u64::MAX,
                entries: vec![vec![0; l.max_value as usize].into()],
                synced: false,
            }),
            Body::Command(state::Command {
                id: epoch.into(),
                name: name.clone(),
                payload: vec![0; l.max_payload as usize].into(),
            }),
            Body::Query(state::Query {
                name: name.clone(),
                args: vec![0; l.max_query_args as usize].into(),
            }),
            Body::OpenChannel(state::OpenChannel {
                name: name.clone(),
                payload: vec![0; l.max_payload as usize].into(),
            }),
            Body::QueryResult(state::QueryResult {
                data: vec![0; l.max_query_result as usize].into(),
            }),
            Body::Blob(state::Blob {
                data: vec![0; l.page_bytes as usize].into(),
            }),
            Body::BlobHashes(state::BlobHashes {
                hashes: vec![0; 32768].into(),
            }),
            Body::BlobHead(state::BlobHead {
                size: u64::MAX,
                digest: vec![0; 32].into(),
            }),
            Body::ReadBlob(state::ReadBlob {
                name: name.clone(),
                variant: vec![0; 64].into(),
                from: u64::MAX,
                chunk_size: u64::MAX,
                digest: vec![0; 32].into(),
            }),
            Body::WriteBlob(state::WriteBlob {
                prefix: name.clone(),
                size: u64::MAX,
                chunk_size: u64::MAX,
                digest: vec![0; 32].into(),
            }),
            Body::BlobReady(state::BlobReady { held: u64::MAX }),
            Body::SyncSummary(summary),
            Body::SyncBatch(state::SyncBatch {
                collection: name.clone(),
                entries: vec![state::SharedEntry {
                    id: name,
                    value: vec![0; l.max_value as usize].into(),
                    deleted: true,
                    time_ms: u64::MAX,
                    counter: u32::MAX,
                    writer: vec![0; 32].into(),
                }],
            }),
        ];
        for body in bodies {
            let m = state::Envelope {
                version: u32::MAX,
                body: Some(body),
            };
            assert!(m.encoded_len() <= bound, "{} > {}", m.encoded_len(), bound);
        }
    }
}

fn uvarint(mut value: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while value >= 128 {
        out.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    out.push(value as u8);
    out
}
fn field(number: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![number << 3 | 2];
    out.extend(uvarint(value.len()));
    out.extend_from_slice(value);
    out
}
fn raw_frame(message: &[u8]) -> Vec<u8> {
    let mut out = (message.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(message);
    out
}
fn request(body: u8, fields: &[Vec<u8>]) -> Vec<u8> {
    let mut msg = vec![8, 1];
    let joined = fields.concat();
    msg.extend(field(body, &joined));
    msg
}

#[test]
fn head_rejects_all_noncanonical_forms_before_payload() {
    let name = field(1, b"q");
    let payload = field(2, b"x");
    let id = field(1, &[7; 16]);
    let mut after_body = request(7, std::slice::from_ref(&name));
    after_body.extend([0xc2, 2, 1, 1]);
    let mut second_body = request(7, std::slice::from_ref(&name));
    second_body.extend(field(10, &name));
    let mut second_payload = request(7, std::slice::from_ref(&name));
    second_payload.extend(field(2, &[1]));
    let mut two_versions = vec![8, 1];
    two_versions.extend(request(7, std::slice::from_ref(&name)));
    let mut nonshort_version = vec![8, 0x81, 0];
    nonshort_version.extend(&request(7, std::slice::from_ref(&name))[2..]);
    let mut overflow_version = vec![8, 0x80, 0x80, 0x80, 0x80, 0x10];
    overflow_version.extend(&request(7, std::slice::from_ref(&name))[2..]);
    let cases = vec![
        request(7, &[field(1, &[b'a'; 65]), payload.clone()]),
        request(7, &[field(1, &[0xff]), payload.clone()]),
        request(7, &[field(1, &[]), payload.clone()]),
        request(7, &[name.clone(), field(2, &[])]),
        request(6, &[field(1, &[7; 15]), field(2, b"c")]),
        request(6, &[field(2, b"c"), id]),
        request(7, &[name.clone(), name.clone()]),
        request(7, &[name.clone(), field(3, &[1])]),
        request(7, &[vec![8, 1]]),
        after_body,
        second_body,
        request(7, &[name.clone(), payload, field(3, &[1])]),
        second_payload,
        two_versions,
        nonshort_version,
        overflow_version,
        vec![8, 1],
        vec![8, 1, 58, 9, 10, 1, b'q'],
        vec![],
        vec![8, 1, 58, 6, 10, 1, b'q', 18, 2, 1],
    ];
    for message in cases {
        let framed = raw_frame(&message);
        let mut reader = Cursor::new(framed);
        assert!(
            matches!(
                wire::read_head(&mut reader, 4096, 64, COUNTS),
                Err(wire::Error::Malformed)
            ),
            "{message:x?}"
        );
    }
}

#[test]
fn huge_declared_payload_does_not_read_the_payload() {
    let size = 4 << 20;
    for body in [6, 7, 10] {
        let mut fields = if body == 6 {
            field(1, &[7; 16])
        } else {
            Vec::new()
        };
        fields.extend(field(if body == 6 { 2 } else { 1 }, b"name"));
        fields.push(if body == 6 { 26 } else { 18 });
        fields.extend(uvarint(size));
        let mut message = vec![8, 1, body << 3 | 2];
        message.extend(uvarint(fields.len() + size));
        message.extend(fields);
        let mut bytes = ((message.len() + size) as u32).to_be_bytes().to_vec();
        bytes.extend(&message);
        let header_len = bytes.len();
        // No payload bytes are provided: any attempt to read them fails.
        let mut input = Cursor::new(&bytes);
        let head = wire::read_head(&mut input, 8 << 20, 64, COUNTS).unwrap();
        assert_eq!(head.payload, size);
        drop(head);
        assert_eq!(input.position() as usize, header_len);
        let mut input = Cursor::new(&bytes);
        assert!(matches!(
            wire::read_head(&mut input, 8 << 20, 64, COUNTS)
                .unwrap()
                .rest(),
            Err(wire::Error::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof
        ));
    }
}

#[test]
fn oversized_frame_length_is_refused_before_reading_its_body() {
    let mut bytes = (1u32 << 31).to_be_bytes().to_vec();
    bytes.extend_from_slice(b"unread body");
    let mut input = Cursor::new(bytes);
    assert!(matches!(
        wire::read(&mut input, 1024, COUNTS),
        Err(wire::Error::Frame)
    ));
    assert_eq!(input.position(), 4);
}
