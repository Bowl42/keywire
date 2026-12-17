export class SessionClosed extends Error {
  constructor(reason: string) {
    super(`mux: session closed: ${reason}`);
  }
}

export class ProtocolError extends Error {
  constructor(reason: string) {
    super(`mux: protocol violation: ${reason}`);
  }
}

export class ResetError extends Error {
  constructor(
    readonly code: number,
    readonly remote: boolean,
  ) {
    super(`mux: stream reset by ${remote ? "remote" : "local"} side (code ${code})`);
  }
}

// WriteQueueFull rejects a write beyond the stream's write queue limit; the
// stream is reset with it. A writer that awaits each write never sees it.
export class WriteQueueFull extends Error {
  constructor() {
    super("mux: write queue limit exceeded; await writes to pace them");
  }
}

// StreamClosed is read's error once close has given up reading.
export class StreamClosed extends Error {
  constructor() {
    super("mux: stream closed");
  }
}

// GoingAway refuses a stream on a session that has stopped opening them;
// another session to the peer takes it.
export class GoingAway extends Error {
  constructor() {
    super("mux: session going away");
  }
}

// SessionDrained ends a session once both sides went away and every stream
// ended: a normal end.
export class SessionDrained extends Error {
  constructor() {
    super("mux: session drained");
  }
}

// TooManyStreams refuses a stream past the session's maxStreams; it opens
// once one ends.
export class TooManyStreams extends Error {
  constructor() {
    super("mux: too many streams");
  }
}
