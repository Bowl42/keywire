// The errors of keywire/state, as Go's state package names them
// (spec/state.md, section 3).

// Failure is a request the other device refused or could not serve, by
// code: "forbidden", "not_found", "busy", "bad_request", "too_large",
// "stale", "short", "timeout", "internal", "indeterminate", "version",
// "chunk_size", "digest", "corrupt", "changed", or a code a source gave.
// With "version", supported are the versions the Node speaks: a Node that
// speaks only older ones runs an older State.
export class Failure extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly supported?: number[],
  ) {
    super(`keywire: state ${code}: ${message}`);
  }
}

// TooManyPending is a command a Remote's outbox has no room for.
export class TooManyPending extends Error {
  constructor() {
    super("keywire: too many commands are pending");
  }
}

// Uncertain is a command that may or may not have run and is no longer
// sent: the application reads state and decides (spec/state.md, 2.4).
export class Uncertain extends Error {
  constructor(
    readonly id: Uint8Array,
    why: string,
  ) {
    super(`keywire: the command's outcome is uncertain: ${why}`);
  }
}

// StateFull is a write, mirror or queue past one of its limits.
export class StateFull extends Error {
  constructor(what = "the state is full") {
    super(`keywire: ${what}`);
  }
}

// Indeterminate is a store write that may or may not have kept its
// changes; the State stops on it (spec/state.md, 4.1).
export class Indeterminate extends Error {
  constructor(cause?: unknown) {
    super("keywire: a store write may or may not have kept its changes", { cause });
  }
}

// Stopped is a call to a State that stopped or closed.
export class Stopped extends Error {
  constructor(cause?: unknown) {
    super("keywire: the state stopped", { cause });
  }
}

// NotReady is a shared collection read or written before the State's
// extension was attached and its first open completed.
export class NotReady extends Error {
  constructor() {
    super("keywire: the shared collection is not open yet");
  }
}

// Forbidden is a shared collection this device's role does not let it
// hold, or a write allow refuses.
export class Forbidden extends Error {
  constructor(what: string) {
    super(`keywire: forbidden: ${what}`);
  }
}

// InvalidExchange is a message breaking the protocol.
export class InvalidExchange extends Error {
  constructor(what = "an invalid state exchange") {
    super(`keywire: ${what}`);
  }
}
