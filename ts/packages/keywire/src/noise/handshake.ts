import { type CipherState, MAX_MESSAGE } from "./cipher.ts";
import { type Bytes, concat, DHLEN, dh, type Keypair, TAGLEN } from "./crypto.ts";
import { SymmetricState } from "./symmetric.ts";

// IK authenticates two roster members; the initiator knows the responder's
// static key. XX connects to a relay without a pinned key. XXpsk3 pairs a
// new device using the invite's one-time secret.
export type Pattern = "IK" | "XX" | "XXpsk3";

type Token = "e" | "s" | "ee" | "es" | "se" | "ss" | "psk";

const patterns: Record<Pattern, { name: string; responderPre: boolean; messages: Token[][] }> = {
  IK: {
    name: "Noise_IK_25519_AESGCM_SHA256",
    responderPre: true,
    messages: [
      ["e", "es", "s", "ss"],
      ["e", "ee", "se"],
    ],
  },
  XX: {
    name: "Noise_XX_25519_AESGCM_SHA256",
    responderPre: false,
    messages: [["e"], ["e", "ee", "s", "es"], ["s", "se"]],
  },
  XXpsk3: {
    name: "Noise_XXpsk3_25519_AESGCM_SHA256",
    responderPre: false,
    messages: [["e"], ["e", "ee", "s", "es"], ["s", "se", "psk"]],
  },
};

export interface HandshakeConfig {
  pattern: Pattern;
  initiator: boolean;
  prologue?: Bytes;
  static: Keypair;
  // Required for the IK initiator.
  remoteStatic?: Bytes;
  // Required for XXpsk3.
  psk?: Bytes;
  // Fixed ephemeral key, for test vectors only.
  ephemeral?: Keypair;
  // keepKeys lets the transport ciphers be saved, for a session that its
  // host restores after dropping it from memory.
  keepKeys?: boolean;
}

export class Handshake {
  readonly #c: HandshakeConfig;
  readonly #ss: SymmetricState;
  readonly #messages: Token[][];
  readonly #psk: boolean;
  #index = 0;
  #e: Keypair | undefined;
  #re: Bytes | undefined;
  #rs: Bytes | undefined;
  #ciphers: { send: CipherState; recv: CipherState } | undefined;
  #hash: Bytes | undefined;

  private constructor(c: HandshakeConfig, ss: SymmetricState) {
    this.#c = c;
    this.#ss = ss;
    this.#messages = patterns[c.pattern].messages;
    this.#psk = this.#messages.some((m) => m.includes("psk"));
    this.#e = c.ephemeral;
    this.#rs = c.remoteStatic;
  }

  static async create(c: HandshakeConfig): Promise<Handshake> {
    if (c.static.publicKey.length !== DHLEN) throw new Error("noise: static key must be 32 bytes");
    if (c.pattern === "IK" && c.initiator && c.remoteStatic?.length !== DHLEN) {
      throw new Error("noise: IK initiator needs the 32-byte remote static key");
    }
    if (c.pattern === "XXpsk3" && c.psk?.length !== 32)
      throw new Error("noise: XXpsk3 needs a 32-byte PSK");
    if (c.pattern !== "XXpsk3" && c.psk) throw new Error(`noise: ${c.pattern} takes no PSK`);

    const p = patterns[c.pattern];
    const ss = await SymmetricState.create(p.name);
    await ss.mixHash(c.prologue ?? new Uint8Array(0));
    if (p.responderPre) {
      await ss.mixHash(c.initiator ? c.remoteStatic! : c.static.publicKey);
    }
    return new Handshake(c, ss);
  }

  get done(): boolean {
    return this.#ciphers !== undefined;
  }

  // The peer's authenticated static key once it has been read.
  get remoteStatic(): Bytes | undefined {
    return this.#rs;
  }

  // The handshake hash, used as channel binding (pairing SAS).
  get hash(): Bytes {
    if (!this.#hash) throw new Error("noise: handshake not done");
    return this.#hash;
  }

  // Snapshot after the most recent message, including before XX message 3.
  get binding(): Bytes {
    return this.#ss.h.slice();
  }

  ciphers(): { send: CipherState; recv: CipherState } {
    if (!this.#ciphers) throw new Error("noise: handshake not done");
    return this.#ciphers;
  }

  async writeMessage(payload: Bytes): Promise<Bytes> {
    const tokens = this.#next(true);
    const out: Bytes[] = [];
    for (const t of tokens) {
      switch (t) {
        case "e":
          this.#e ??= await this.#ss.backend.generateKeypair();
          out.push(this.#e.publicKey);
          await this.#ss.mixHash(this.#e.publicKey);
          if (this.#psk) await this.#ss.mixKey(this.#e.publicKey);
          break;
        case "s":
          out.push(await this.#ss.encryptAndHash(this.#c.static.publicKey));
          break;
        default:
          await this.#mix(t);
      }
    }
    out.push(await this.#ss.encryptAndHash(payload));
    const msg = concat(...out);
    if (msg.length > MAX_MESSAGE) throw new Error("noise: message exceeds limit");
    await this.#advance();
    return msg;
  }

  async readMessage(msg: Bytes): Promise<Bytes> {
    if (msg.length > MAX_MESSAGE) throw new Error("noise: message exceeds limit");
    const tokens = this.#next(false);
    let off = 0;
    const take = (n: number): Bytes => {
      if (off + n > msg.length) throw new Error("noise: message too short");
      const start = off;
      off += n;
      return msg.subarray(start, off);
    };
    for (const t of tokens) {
      switch (t) {
        case "e":
          this.#re = take(DHLEN).slice();
          await this.#ss.mixHash(this.#re);
          if (this.#psk) await this.#ss.mixKey(this.#re);
          break;
        case "s":
          this.#rs = await this.#ss.decryptAndHash(
            take(this.#ss.cs.hasKey ? DHLEN + TAGLEN : DHLEN).slice(),
          );
          break;
        default:
          await this.#mix(t);
      }
    }
    const payload = await this.#ss.decryptAndHash(msg.slice(off));
    await this.#advance();
    return payload;
  }

  #next(writing: boolean): Token[] {
    const tokens = this.#messages[this.#index];
    if (!tokens) throw new Error("noise: handshake already done");
    if ((this.#index % 2 === 0) !== (writing === this.#c.initiator)) {
      throw new Error(writing ? "noise: not our turn to write" : "noise: not our turn to read");
    }
    return tokens;
  }

  async #mix(t: "ee" | "es" | "se" | "ss" | "psk"): Promise<void> {
    const init = this.#c.initiator;
    const s = this.#c.static.privateKey;
    switch (t) {
      case "ee":
        return this.#ss.mixKey(await dh(this.#need(this.#e).privateKey, this.#need(this.#re)));
      case "es":
        return this.#ss.mixKey(
          init
            ? await dh(this.#need(this.#e).privateKey, this.#need(this.#rs))
            : await dh(s, this.#need(this.#re)),
        );
      case "se":
        return this.#ss.mixKey(
          init
            ? await dh(s, this.#need(this.#re))
            : await dh(this.#need(this.#e).privateKey, this.#need(this.#rs)),
        );
      case "ss":
        return this.#ss.mixKey(await dh(s, this.#need(this.#rs)));
      case "psk":
        return this.#ss.mixKeyAndHash(this.#need(this.#c.psk));
    }
  }

  #need<T>(v: T | undefined): T {
    if (v === undefined) throw new Error("noise: pattern used a key before it was known");
    return v;
  }

  async #advance(): Promise<void> {
    this.#index++;
    if (this.#index < this.#messages.length) return;
    const [c1, c2] = await this.#ss.split(this.#c.keepKeys);
    this.#hash = this.#ss.h;
    this.#ciphers = this.#c.initiator ? { send: c1, recv: c2 } : { send: c2, recv: c1 };
  }
}
