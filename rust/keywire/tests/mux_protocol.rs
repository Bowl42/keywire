use keywire::mux::{PrefixError, ServicePrefix, StreamIdError, StreamIds};

#[test]
fn stream_ids_and_goaway() {
    for dialer in [false, true] {
        let mut local = StreamIds::new(dialer);
        let mut peer = StreamIds::new(!dialer);
        let first = local.open().unwrap();
        assert_eq!(first, if dialer { 1 } else { 2 });
        peer.receive_open(first).unwrap();
        assert_eq!(peer.receive_open(first), Err(StreamIdError::InvalidPeerId));
        assert_eq!(
            peer.receive_open(if dialer { 2 } else { 1 }),
            Err(StreamIdError::InvalidPeerId)
        );
        let second = local.open().unwrap();
        peer.receive_open(second).unwrap();
        assert!(peer.was_used(first));
        assert!(!peer.was_used(second + 2));
        peer.receive_go_away().unwrap();
        assert!(peer.going_away());
        assert_eq!(peer.open(), Err(StreamIdError::GoingAway));
        assert_eq!(
            peer.receive_open(second + 2),
            Err(StreamIdError::PeerGoingAway)
        );
        assert_eq!(peer.receive_go_away(), Err(StreamIdError::DuplicateGoAway));
    }
}

#[test]
fn service_encoding_prefixes() {
    for service in 0..=255 {
        for enabled in [false, true] {
            let mut prefix = ServicePrefix::new(enabled);
            assert_eq!(prefix.push(&[]).unwrap(), (0, None));
            let carries = enabled && (service == 0 || service >= 16);
            let first = prefix.push(&[service]).unwrap();
            if carries {
                assert_eq!(first, (1, None));
                assert_eq!(prefix.finish(), Err(PrefixError::Incomplete));
                assert_eq!(prefix.push(&[1, 42]).unwrap(), (1, Some((service, 1))));
            } else {
                assert_eq!(first, (1, Some((service, 0))));
            }
            assert_eq!(prefix.finish(), Ok(()));
        }
    }
    let mut prefix = ServicePrefix::new(true);
    assert_eq!(prefix.push(&[0, 2]), Err(PrefixError::UnknownEncoding));
    let mut prefix = ServicePrefix::new(true);
    assert_eq!(prefix.push(&[16, 0, 7]).unwrap(), (2, Some((16, 0))));
}
