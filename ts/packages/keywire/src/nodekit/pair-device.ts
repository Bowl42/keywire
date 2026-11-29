import type { Limits } from "../conn.ts";
import type { Bytes } from "../noise/crypto.ts";
import { generateSealedKeypair } from "../noise/sealed.ts";
import { type PairResult, pair } from "../pair.ts";
import { pairRelay } from "../pair-relay.ts";
import { KeptDevice } from "./device.ts";
import { generateSealedSigner } from "./sealed-signer.ts";
import type { DeviceStore } from "./store.ts";

// PairTarget is the Node to pair with, reached at url or through a relay:
// exactly one of the two.
export interface PairTarget {
  // network is the 32-byte NetworkID, and node the Node's static key.
  network: Bytes;
  node: Bytes;
  url?: string;
  // relay is a relay the Node registers at, with its 16-byte Node id.
  relay?: { url: string; node: Bytes };
  // secret is the invite's; without one, the device knocks.
  secret?: Bytes;
  // data is what the application has the device bring, at most
  // MAX_PAIR_DATA bytes, for the Node's application to read.
  data?: Uint8Array;
}

// PairDeviceOptions say what pairDevice pairs as, and where it keeps the
// device.
export interface PairDeviceOptions {
  // app identifies the application, as validApp requires.
  app: string;
  domain?: string;
  // name is how the device appears in its Network's records, as validName
  // requires.
  name: string;
  // onCode shows the code to compare with the Node's.
  onCode?: (code: string) => void;
  // limits bound the pairing; defaultLimits by default.
  limits?: Limits;
  // store keeps the device, in place of any it kept.
  store: DeviceStore;
  // now is the roster's clock, in ms since the epoch; Date.now by default.
  now?: () => number;
  // signal aborts the pairing as PairOptions.signal does: until the Node
  // accepts, pairDevice rejects with signal.reason and keeps nothing; once
  // it has, the device is kept all the same.
  signal?: AbortSignal;
  // signing has the device draw a signing key, state it as it pairs
  // (PairOptions.signer) and keep it, sealed as its keypair is, so that it
  // can sign statements (KeptDevice.signStatement).
  signing?: boolean;
}

// pairDevice pairs new keys with a Node as a member and keeps the device,
// with the roster the pairing pulled (PairResult.records), in opts.store in
// place of any other.
export async function pairDevice(target: PairTarget, opts: PairDeviceOptions): Promise<KeptDevice> {
  if ((target.url === undefined) === (target.relay === undefined))
    throw new Error("keywire: a PairTarget names a url or a relay, not both");
  const now = opts.now ?? Date.now;
  const keys = await generateSealedKeypair();
  const signing = opts.signing ? await generateSealedSigner(keys.sealed.kind) : undefined;
  const options = {
    app: opts.app,
    ...(opts.domain !== undefined && { domain: opts.domain }),
    network: target.network,
    keypair: keys.keypair,
    remote: target.node,
    name: opts.name,
    ...(target.secret && { secret: target.secret }),
    ...(target.data !== undefined && { data: target.data }),
    ...(opts.onCode && { onCode: opts.onCode }),
    ...(opts.limits && { limits: opts.limits }),
    ...(opts.signal && { signal: opts.signal }),
    ...(signing && { signer: signing.signer }),
    now,
  };
  const paired: PairResult = target.relay
    ? await pairRelay(target.relay.url, target.relay.node, options)
    : await pair(target.url!, options);
  const { records } = paired;
  const device = {
    sealed: keys.sealed,
    network: target.network,
    node: target.node,
    url: target.url ?? "",
    ...(signing && { signer: signing.sealed }),
  };
  await opts.store.save(device, records);
  return KeptDevice.of(device, records, opts.store, now(), opts.domain);
}
