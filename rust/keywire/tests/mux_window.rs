use keywire::mux::{
    CONN_WINDOW, MAX_CONN_WINDOW, MAX_STREAM_WINDOW, MAX_VARINT, ReceiveWindow, STREAM_WINDOW,
    SendWindow, WindowError,
};

#[test]
fn send_window_rejects_excess_and_overflow() {
    let mut window = SendWindow::new(CONN_WINDOW, MAX_CONN_WINDOW).unwrap();
    assert_eq!(window.grant(MAX_VARINT), Err(WindowError::InvalidIncrement));
    assert_eq!(
        window.grant(MAX_CONN_WINDOW - CONN_WINDOW + 1),
        Err(WindowError::InvalidIncrement)
    );
    assert_eq!(window.grant(0), Err(WindowError::InvalidIncrement));
    window.reserve(CONN_WINDOW).unwrap();
    assert_eq!(window.reserve(1), Err(WindowError::InsufficientCredit));
    window.grant(MAX_CONN_WINDOW).unwrap();
    assert_eq!(window.available(), MAX_CONN_WINDOW);
}

#[test]
fn receive_window_batches_and_widens_once() {
    let mut window =
        ReceiveWindow::new(STREAM_WINDOW, 2 * STREAM_WINDOW, MAX_STREAM_WINDOW).unwrap();
    let batch = STREAM_WINDOW / 8;
    window.receive(2 * batch).unwrap();
    assert_eq!(window.consume(batch - 1).unwrap(), None);
    assert_eq!(window.consume(1).unwrap(), Some(STREAM_WINDOW + batch));
    assert_eq!(window.consume(batch).unwrap(), None);
    window.receive(batch).unwrap();
    assert_eq!(window.consume(batch).unwrap(), Some(2 * batch));
    assert_eq!(window.consume(1), Err(WindowError::InvalidConsumption));
    assert_eq!(
        window.receive(window.available() + 1),
        Err(WindowError::InsufficientCredit)
    );
}
