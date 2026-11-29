// ErrorCode names what went wrong, one code for each of Go's sentinel
// errors (keywire.ErrClosed and so on), so that both act alike on it:
//
//   - "closed": the Client was closed (Go: ErrClosed).
//   - "self": the key is this device's own (ErrSelf).
//   - "not-admitted": the key or Node id names no device the Network
//     admits now, neither an owner (not in conflict) nor a member, by this
//     device's roster or a forwarding Node's (ErrNotAdmitted).
//   - "conflicted-node": two owners claim the Node; neither is admitted
//     until one is removed (ErrConflictedNode).
//   - "unreachable": no path reaches the device now, such as a member no
//     Node this device is connected to holds, or a key this device is not
//     connected to and its roster does not admit; trying again later may
//     succeed (ErrUnreachable). Its cause, if any, is why the last path
//     failed, such as "busy".
//   - "busy": a Node or relay is at one of its limits; trying again later
//     may succeed (ErrBusy).
//   - "refused": a Node or relay declined, or the connection does not allow
//     the call; trying again will not succeed (ErrRefused).
//   - "invalid-token": a share or invite token that does not verify
//     (ErrInvalidToken).
//   - "share-ended": the Node ended the share this guest presented
//     (ErrShareEnded).
//   - "not-extension": no extension serves the service on the connection,
//     or the connection is not one between admitted devices
//     (ErrNotExtension).
//   - "incompatible-version": the server closed the WebSocket with
//     CLOSE_INCOMPATIBLE: it speaks another keywire version. Trying again
//     will not succeed until one side runs the other's
//     (ErrIncompatibleVersion).
export type ErrorCode =
  | "closed"
  | "self"
  | "not-admitted"
  | "conflicted-node"
  | "unreachable"
  | "busy"
  | "refused"
  | "invalid-token"
  | "share-ended"
  | "not-extension"
  | "incompatible-version";

const messages: Record<ErrorCode, string> = {
  closed: "closed",
  self: "the key is this device's own",
  "not-admitted": "not admitted to the Network",
  "conflicted-node": "the Node is in conflict",
  unreachable: "unreachable",
  busy: "busy",
  refused: "refused",
  "invalid-token": "invalid token",
  "share-ended": "share ended",
  "not-extension": "no extension serves that service on this connection",
  "incompatible-version": "incompatible version: the peer speaks another keywire version",
};

// KeywireError is an error a caller acts on by its code. Other errors,
// such as a failed handshake or a malformed message, carry only a message.
// One may wrap another as its cause, as Go wraps one sentinel in another:
// isKeywireError finds a code anywhere along the causes, as errors.Is.
export class KeywireError extends Error {
  // detail, if given, says more after the code's message; cause, if given,
  // is the error it wraps, whose message follows.
  constructor(
    readonly code: ErrorCode,
    detail?: string,
    cause?: unknown,
  ) {
    const why = cause instanceof Error ? cause.message.replace(/^keywire: /, "") : undefined;
    super(
      `keywire: ${messages[code]}${detail ? `: ${detail}` : ""}${why ? `: ${why}` : ""}`,
      cause === undefined ? undefined : { cause },
    );
    this.name = "KeywireError";
  }
}

// failedWith is the error of a handshake that failed with error, as
// message says: it wraps error only if the peer speaks another keywire
// version, so that a dial tells that apart and nothing else changes.
export function failedWith(message: string, error: unknown): Error {
  return isKeywireError(error, "incompatible-version")
    ? new Error(message, { cause: error })
    : new Error(message);
}

// MAX_CAUSES bounds the causes isKeywireError follows.
const MAX_CAUSES = 16;

// isKeywireError says whether error, or an error it wraps as its cause, is
// a KeywireError of code, as Go's errors.Is.
export function isKeywireError(error: unknown, code: ErrorCode): boolean {
  for (let i = 0; i < MAX_CAUSES && error instanceof Error; i++) {
    if (error instanceof KeywireError && error.code === code) return true;
    error = error.cause;
  }
  return false;
}
