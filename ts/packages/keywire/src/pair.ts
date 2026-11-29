import {
  checkPairOptions,
  limitsOf,
  MAX_BUFFERED,
  type Paired,
  type PairOptions,
  pairPath,
} from "./conn.ts";
import { Roster } from "./roster/state.ts";
import { syncRoster } from "./roster-sync/sync.ts";
import { checkUrl } from "./urls.ts";
import { WsPath } from "./ws.ts";

// PairResult is what a pairing gives: the device keeps both to connect
// again as the device the Node admitted.
export interface PairResult {
  // credentials are the records that admit this device, to send with each
  // handshake (DialOptions.credentials, ClientOptions.credentials).
  credentials: Uint8Array[];
  // records are the Network's roster, pulled from the Node once it let the
  // device in: the credentials and every record the Node holds, such as
  // where each Node is reached. If the pull fails, they are the
  // credentials alone, and the rest comes with the next connection's sync.
  records: Uint8Array[];
}

// pair pairs with the device at url with an invite's secret (Noise
// XXpsk3), or knocks without one (Noise XX); once the Node's application
// lets it in, the Node admits opts.keypair from then on. The device must
// prove it holds opts.remote, and confirms the pairing under the new keys.
// The pairing's connection carries only the roster pull, and is closed
// before pair returns: connect again with the credentials (dial, Client).
export async function pair(url: string, opts: PairOptions): Promise<PairResult> {
  checkUrl(url);
  checkPairOptions(opts);
  const limits = limitsOf(opts);
  const { signal } = opts;
  const path = await WsPath.open(url, MAX_BUFFERED, limits.handshakeTimeoutMs, signal).catch(
    (e: unknown) => {
      throw signal?.aborted ? signal.reason : e;
    },
  );
  return pullRoster(await pairPath(path, opts, url), opts.network, opts.now, signal, opts.domain);
}

// pullRoster pulls the roster over a pairing's connection, then closes it;
// now is the roster's clock, and signal cuts the pull short.
export async function pullRoster(
  paired: Paired,
  network: Uint8Array,
  now: () => number = Date.now,
  signal?: AbortSignal,
  domain?: string,
): Promise<PairResult> {
  const { conn, credentials } = paired;
  const abort = () => conn.close();
  signal?.addEventListener("abort", abort, { once: true });
  try {
    const roster = Roster.open(network, credentials, now(), domain);
    if (signal?.aborted) return { credentials, records: credentials.slice() };
    const sync = syncRoster(conn, roster, () => {}, { now });
    try {
      await sync.sync();
      return { credentials, records: roster.records() };
    } catch {
      // The pairing holds without the pull: the roster comes later.
      return { credentials, records: credentials.slice() };
    } finally {
      sync.close();
    }
  } finally {
    signal?.removeEventListener("abort", abort);
    conn.close();
  }
}
