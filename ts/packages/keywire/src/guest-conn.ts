import {
  type CompressionMode,
  Conn,
  type Limits,
  markGuest,
  openGuestExtensionStream,
  type StreamOptions,
  serveGuestExtensions,
} from "./conn.ts";
import { KeywireError } from "./errors.ts";
import {
  type GuestBinding,
  type InviteOptions,
  redeemInvite,
  validInviteOptions,
} from "./guest/invite.ts";
import type { MsgPath } from "./msg-path.ts";
import type { Compression } from "./mux/codec.ts";
import { CODE_REFUSED } from "./mux/frame.ts";
import { Signal } from "./mux/signal.ts";
import type { Stream } from "./mux/stream.ts";
import type { Bytes } from "./noise/crypto.ts";
import type { Handshake } from "./noise/handshake.ts";

// ExtensionStream is an extension stream the Node opened to its guest, and
// its service.
export interface ExtensionStream {
  service: number;
  stream: Stream;
}

// A guest link never participates in the device's own Network services.
// With a share, it carries extension streams both ways: the guest opens
// any extension service (openExtensionStream), and takes those the Node
// opens (acceptExtensionStream).
export class GuestConn extends Conn {
  readonly #binding: GuestBinding;
  readonly #shared: boolean;
  #inviteAttempt = false;
  // #extensions are the extension streams the Node opened that
  // acceptExtensionStream has not taken, at most limits.extensionStreams.
  readonly #extensions: ExtensionStream[] = [];
  readonly #extensionSignal = new Signal();
  #ended: Error | undefined;

  constructor(
    path: MsgPath,
    hs: Handshake,
    peer: Bytes,
    limits: Limits,
    binding: GuestBinding,
    shared: boolean,
    features = 0n,
    compression?: Compression,
    compressionMode: CompressionMode = "auto",
  ) {
    super(path, hs, peer, limits, true, false, undefined, features, compression, compressionMode);
    markGuest(this);
    this.#binding = {
      ...(binding.domain !== undefined && { domain: binding.domain }),
      network: binding.network.slice(),
      identity: binding.identity.slice(),
      anonymous: binding.anonymous,
      hash: binding.hash.slice(),
    };
    this.#shared = shared;
    if (!shared) return;
    // Registered before the first record is read: none is missed.
    serveGuestExtensions(this, (service, stream) => {
      if (this.#ended || this.#extensions.length >= limits.extensionStreams) {
        stream.reset(CODE_REFUSED);
        return;
      }
      stream.peer = this.peer;
      this.#extensions.push({ service, stream });
      this.#extensionSignal.notify();
    });
    void this.closed.then((err) => {
      this.#ended = err;
      // The session reset the streams with it.
      this.#extensions.length = 0;
      this.#extensionSignal.notify();
    });
  }

  override openStream(options?: StreamOptions): Stream {
    if (!this.#shared) throw new KeywireError("refused");
    return super.openStream(options);
  }

  override acceptStream(): Promise<Stream> {
    if (!this.#shared) return Promise.reject(new KeywireError("refused"));
    return super.acceptStream();
  }

  // openExtensionStream opens a stream of an extension service,
  // FIRST_EXTENSION_SERVICE to LAST_EXTENSION_SERVICE, to the Node, as
  // Go's Conn.OpenExtensionStream: any such service, as what the guest
  // speaks is its own choice, and the Node refuses, code 1, one it does
  // not serve guests. It throws "not-extension" on a connection made
  // without a share.
  openExtensionStream(service: number, options?: StreamOptions): Stream {
    if (!this.#shared) throw new KeywireError("not-extension", "a connection without a share");
    const st = openGuestExtensionStream(this, service, options);
    st.peer = this.peer;
    return st;
  }

  // acceptExtensionStream returns the next extension stream the Node
  // opened, and its service, as Go's Conn.AcceptExtensionStream: at most
  // limits.extensionStreams wait to be taken, past which a stream is
  // refused. The caller owns the stream, and resets one of a service it
  // does not speak. It rejects with "not-extension" on a connection made
  // without a share, and with the reason once the connection has ended.
  async acceptExtensionStream(): Promise<ExtensionStream> {
    if (!this.#shared) throw new KeywireError("not-extension", "a connection without a share");
    for (;;) {
      if (this.#ended) throw this.#ended;
      const next = this.#extensions.shift();
      if (next) return next;
      await this.#extensionSignal.wait();
    }
  }

  // Redemption returns a share for a new dial; this link stays invite-only.
  async acceptInvite(
    invite: Uint8Array,
    inviteSeed: Uint8Array,
    opts: InviteOptions = {},
  ): Promise<Uint8Array> {
    // Options over their limits are refused before the one attempt is spent.
    if (this.#shared || this.#inviteAttempt || !validInviteOptions(opts, this.#binding.anonymous))
      throw new KeywireError("refused");
    this.#inviteAttempt = true;
    return redeemInvite(this, this.#binding, invite, inviteSeed, opts);
  }
}
