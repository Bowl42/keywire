import { DurableObject } from "cloudflare:workers";
import {
  type DiscoveryEntry,
  type DiscoveryNode,
  type DiscoveryPut,
  DiscoveryService,
  MemoryDiscoveryDirectory,
  type SameNetwork,
} from "@openvandra/keywire/relay-server/discovery";
import { settings } from "./config.ts";
import type { Env } from "./env.ts";
import { type Kept, LeasedDirectory } from "./leased-directory.ts";
import { clientAddress } from "./request.ts";

// DIRECTORY is the name of the one directory object.
export const DIRECTORY = "directory";
// MAX_LISTINGS bounds the listings held, all Networks together.
const MAX_LISTINGS = 1 << 16;

// DiscoveryDirectoryObject is the directory of every Network object of a
// relay serving discovery, and answers its lookups: nearby needs the
// listings of every Network in one place. Its listings are kept in its
// storage, so that they outlive it in memory; its rate limits and the
// lookups in flight are not.
export class DiscoveryDirectoryObject extends DurableObject<Env> {
  readonly #directory: LeasedDirectory;
  readonly #lookups: DiscoveryService;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const storage = ctx.storage;
    this.#directory = new LeasedDirectory(
      new MemoryDiscoveryDirectory({ maxEntries: MAX_LISTINGS }),
      {
        held: (session, { entry, expires }) => {
          void storage.put(`listing:${session}`, entry);
          void storage.put(`lease:${session}`, expires);
        },
        renewed: (session, expires) => void storage.put(`lease:${session}`, expires),
        dropped: (session) => {
          void storage.delete(`listing:${session}`);
          void storage.delete(`lease:${session}`);
        },
      },
    );
    void ctx.blockConcurrencyWhile(async () => {
      const listings = await storage.list<DiscoveryEntry>({ prefix: "listing:" });
      const leases = await storage.list<number>({ prefix: "lease:" });
      this.#directory.load(kept(listings, leases));
      // A lease kept without its listing is dropped too.
      for (const key of leases.keys())
        if (!listings.has(`listing:${key.slice("lease:".length)}`)) void storage.delete(key);
    });
    const all = settings(env);
    const s = all.discovery;
    this.#lookups = new DiscoveryService({
      directory: this.#directory,
      domain: all.domain,
      ...(s ? { page: s.page, origins: s.origins, sameNetwork: s.sameNetwork } : {}),
    });
  }

  // fetch answers /nearby and /reach, from the client Cloudflare names.
  override async fetch(req: Request): Promise<Response> {
    return this.#lookups.fetch(req, clientAddress(req.headers));
  }

  put(session: string, entry: DiscoveryEntry | undefined, nowMs: number): Promise<DiscoveryPut> {
    return this.#directory.put(session, entry, nowMs);
  }

  drop(session: string): Promise<void> {
    return this.#directory.drop(session);
  }

  renew(sessions: string[]): Promise<void> {
    return this.#directory.renew(sessions);
  }

  nearby(from: string, rule: SameNetwork): Promise<DiscoveryNode[]> {
    return this.#directory.nearby(from, rule);
  }

  reach(code: string, nowMs: number): Promise<DiscoveryNode | undefined> {
    return this.#directory.reach(code, nowMs);
  }
}

// kept pairs each listing stored with its lease's end; one without a lease
// has ended.
function kept(
  listings: Map<string, DiscoveryEntry>,
  leases: Map<string, number>,
): [string, Kept][] {
  return [...listings].map(([key, entry]) => {
    const session = key.slice("listing:".length);
    return [session, { entry, expires: leases.get(`lease:${session}`) ?? 0 }];
  });
}
