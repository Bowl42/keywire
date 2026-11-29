import { copyBytes } from "../bytes.ts";
import { Client, type ClientOptions } from "../client.ts";
import type { Bytes, Keypair } from "../noise/crypto.ts";
import { openKeypair } from "../noise/sealed.ts";
import { Roster } from "../roster/state.ts";
import { type Signer, type Statement, signStatement } from "../roster/statement.ts";
import { openSigner } from "./sealed-signer.ts";
import type { DeviceStore, RecordStore, StoredDevice } from "./store.ts";

// Standing is a device's place in its Network: "ok" while admitted,
// "revoked" once an owner revoked it, and "expired" once its grant lapsed
// with no renewal heard of.
export type Standing = "ok" | "revoked" | "expired";

// Status is a device's standing, and how long its grant has left.
export interface Status {
  standing: Standing;
  // expiresMs is when the grant lapses unless a Node renews it, in ms
  // since the epoch; absent unless standing is "ok".
  expiresMs?: number;
  // lapsing says less than WatchOptions.lapsingMs of the grant is left:
  // no Node has renewed it, as when the device has not been in use.
  lapsing: boolean;
}

// WatchOptions tune KeptDevice.watch.
export interface WatchOptions {
  // lapsingMs is how much of the grant left makes it lapsing; 7 days by
  // default.
  lapsingMs?: number;
  // everyMs is how often the clock is checked between roster changes; 1
  // minute by default.
  everyMs?: number;
}

// KeptClientOptions are a Client's options but those the device gives.
export type KeptClientOptions = Omit<
  ClientOptions,
  "network" | "keypair" | "roster" | "saveRoster"
>;

// MAX_WATCHERS bounds the watch calls in effect at once.
const MAX_WATCHERS = 64;
const DAY_MS = 24 * 60 * 60 * 1000;

function positive(value: number | undefined, fallback: number, name: string): number {
  const v = value ?? fallback;
  if (!Number.isSafeInteger(v) || v < 1)
    throw new RangeError(`keywire: ${name} must be a positive integer`);
  return v;
}

// KeptDevice is a device of a Network, with its roster: one a DeviceStore
// keeps sealed, as pairDevice pairs it, or one whose keypair the
// application holds itself (from). Its Nodes renew its grant while it is
// in use: a Client it opens keeps connected to them unless passive.
// DeviceInfo is what a KeptDevice holds besides its keys and roster, as
// StoredDevice has it.
export type DeviceInfo = Pick<StoredDevice, "network" | "node" | "url">;

export class KeptDevice {
  // watchers are the watch and watchRoster calls in effect, each told of
  // every roster change.
  readonly #watchers = new Set<() => void>();

  private constructor(
    readonly keypair: Keypair,
    readonly network: Bytes,
    readonly node: Bytes,
    readonly url: string,
    readonly roster: Roster,
    private readonly store: RecordStore,
    private readonly signingKey: Signer | undefined,
  ) {}

  // open opens the device store keeps, or returns undefined if it keeps
  // none. It throws if the keypair cannot be opened, as when a browser
  // lost what sealed it, or the roster kept is not one keywire takes.
  static async open(
    store: DeviceStore,
    nowMs = Date.now(),
    domain?: string,
  ): Promise<KeptDevice | undefined> {
    const kept = await store.load();
    if (!kept) return undefined;
    return KeptDevice.of(kept.device, kept.records, store, nowMs, domain);
  }

  static async of(
    d: StoredDevice,
    records: Uint8Array[],
    store: DeviceStore,
    nowMs: number,
    domain?: string,
  ): Promise<KeptDevice> {
    const signer = d.signer && (await openSigner(d.signer));
    return KeptDevice.from(await openKeypair(d.sealed), d, records, store, nowMs, domain, signer);
  }

  // from is a device whose keypair the application holds itself, as one it
  // imported, with the roster records it has: the Node gave its device a
  // grant (a member record) by some means of the application's, not by
  // pairing. Its standing is what the roster says, as any device's: a
  // device the roster does not admit is admitted by no device of the
  // Network. store keeps its records as they change and forgets them; the
  // keypair is the application's to keep, and so is signer, the key the
  // device signs statements with if its record names one.
  static from(
    keypair: Keypair,
    d: DeviceInfo,
    records: Uint8Array[],
    store: RecordStore,
    nowMs: number,
    domain?: string,
    signer?: Signer,
  ): KeptDevice {
    if (!(keypair.publicKey instanceof Uint8Array) || keypair.publicKey.length !== 32)
      throw new RangeError("keywire: a device's public key is 32 bytes");
    if (!(d.network instanceof Uint8Array) || d.network.length !== 32)
      throw new RangeError("keywire: a NetworkID is 32 bytes");
    if (!(d.node instanceof Uint8Array) || d.node.length !== 32)
      throw new RangeError("keywire: a Node's key is 32 bytes");
    if (typeof d.url !== "string") throw new TypeError("keywire: url is a string");
    const roster = Roster.open(d.network, records, nowMs, domain);
    return new KeptDevice(
      keypair,
      copyBytes(d.network),
      copyBytes(d.node),
      d.url,
      roster,
      store,
      signer,
    );
  }

  // signer is the key the device signs statements with, or undefined if
  // it has none. Its statements verify only while its member record names
  // the key.
  signer(): Signer | undefined {
    return this.signingKey;
  }

  // signStatement signs purpose and data with the device's signing key for
  // its Network; it throws if the device has none.
  signStatement(purpose: string, data: Uint8Array): Promise<Statement> {
    if (!this.signingKey) throw new Error("keywire: the device has no signing key");
    return signStatement(this.signingKey, this.network, purpose, data, this.roster.domain);
  }

  standing(nowMs = Date.now()): Standing {
    if (this.roster.revoked(this.keypair.publicKey)) return "revoked";
    return this.roster.admitted(this.keypair.publicKey, nowMs) ? "ok" : "expired";
  }

  // expiresMs is when the grant that admits the device lapses unless a
  // Node renews it, or undefined if none admits it.
  expiresMs(nowMs = Date.now()): number | undefined {
    if (this.standing(nowMs) !== "ok") return undefined;
    const self = this.keypair.publicKey;
    return this.roster.members(nowMs).find((m) => m.noiseKey.every((b, i) => b === self[i]))
      ?.expiresMs;
  }

  // status is the device's status at nowMs, lapsing with less than
  // lapsingMs (7 days by default) of its grant left.
  status(nowMs = Date.now(), lapsingMs = 7 * DAY_MS): Status {
    const standing = this.standing(nowMs);
    const expiresMs = this.expiresMs(nowMs);
    if (expiresMs === undefined) return { standing, lapsing: false };
    return { standing, expiresMs, lapsing: expiresMs - nowMs < lapsingMs };
  }

  // watch calls f with the device's status now and each time it changes:
  // as its roster changes through a Client it opened, as by a revocation
  // or a renewal a Node syncs, and as its grant runs out. It returns the
  // function that stops it. At most 64 watch at once.
  watch(f: (status: Status) => void, opts: WatchOptions = {}): () => void {
    const lapsingMs = positive(opts.lapsingMs, 7 * DAY_MS, "lapsingMs");
    const everyMs = positive(opts.everyMs, 60_000, "everyMs");
    if (this.#watchers.size >= MAX_WATCHERS)
      throw new RangeError("keywire: too many watchers of a device");
    let last: Status | undefined;
    const check = () => {
      const s = this.status(Date.now(), lapsingMs);
      if (
        last &&
        s.standing === last.standing &&
        s.lapsing === last.lapsing &&
        s.expiresMs === last.expiresMs
      )
        return;
      last = s;
      f(s);
    };
    this.#watchers.add(check);
    const timer = setInterval(check, everyMs);
    check();
    return () => {
      clearInterval(timer);
      this.#watchers.delete(check);
    };
  }

  // watchRoster calls f after each change to the roster made through a
  // Client this device opened: an owner, a Node's record, a member, a
  // name, a revocation or a renewal. f reads the roster itself. It returns
  // the function that stops it. At most 64 watch and watchRoster calls are
  // in effect at once.
  watchRoster(f: () => void): () => void {
    if (typeof f !== "function") throw new TypeError("keywire: f is a function");
    if (this.#watchers.size >= MAX_WATCHERS)
      throw new RangeError("keywire: too many watchers of a device");
    const tell = () => f();
    this.#watchers.add(tell);
    return () => {
      this.#watchers.delete(tell);
    };
  }

  // client opens a Client as this device: its roster syncs with the
  // devices it connects to, each change kept in the store, in order, and
  // told to watch and watchRoster; what they throw goes to opts.onError. With a url, it connects to the Node it paired with
  // there too, as the roster may name no address of it.
  client(opts: KeptClientOptions): Client {
    const client = new Client({
      domain: this.roster.domain,
      ...opts,
      network: this.network,
      keypair: this.keypair,
      roster: this.roster,
      saveRoster: (records) => {
        // What a watcher throws goes to onError, and keeps neither the
        // others nor the save from going on.
        for (const tell of [...this.#watchers]) {
          try {
            tell();
          } catch (e) {
            try {
              opts.onError?.(e);
            } catch {
              // onError's own failure is dropped.
            }
          }
        }
        return this.store.saveRecords(records);
      },
    });
    if (this.url) void client.connect(this.url, this.node).catch(() => {});
    return client;
  }

  // forget forgets the device: it must pair again.
  forget(): Promise<void> {
    return this.store.clear();
  }
}
