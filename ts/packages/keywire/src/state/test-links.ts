// Test helpers: devices with a State attached to a role feed of their own,
// and in-process connections between them as their extensions see them.

import type { StreamOptions } from "../conn.ts";
import { type Extension, type ExtensionLink, RoleFeeds } from "../extension.ts";
import type { Compression } from "../mux/codec.ts";
import type { Stream } from "../mux/stream.ts";
import { testLinks } from "../mux/test-pair.ts";
import type { Role } from "../roster/types.ts";
import { State, type StateOptions } from "./state.ts";

export type DeviceRole = Role | "none";

export interface Device {
  key: Uint8Array<ArrayBuffer>;
  state: State;
  ext: Extension;
  feeds: RoleFeeds;
  role: DeviceRole;
  // setRole changes the device's own role, as its roster would.
  setRole(r: DeviceRole): void;
}

let next = 1;

// device opens a State and, unless attach is false, attaches it with a
// feed of role.
export async function device(opts: StateOptions, role: DeviceRole, attach = true): Promise<Device> {
  const key = new Uint8Array(32);
  key[0] = next++;
  key[31] = 7;
  const state = await State.open(opts);
  const ext = state.extension();
  const feeds = new RoleFeeds(() => {});
  const d: Device = {
    key,
    state,
    ext,
    feeds,
    role,
    setRole: (r) => {
      d.role = r;
      feeds.set(r === "none" ? undefined : r, "");
    },
  };
  if (attach) attachDevice(d);
  return d;
}

export function attachDevice(d: Device): void {
  const feed = d.feeds.make(d.role === "none" ? undefined : d.role, "");
  d.ext.attach?.({ self: d.key, role: feed });
}

export interface Connection {
  // ab is a's link to b, ba b's to a.
  ab: ExtensionLink;
  ba: ExtensionLink;
  // opened counts the streams each side opened.
  opened: { a: number; b: number };
  // bytes are what a and b wrote on the connection so far.
  bytes(): { a: number; b: number };
  end(): void;
}

export interface ConnectOptions {
  // compression, if set, gives both sides the codec, as a connection
  // whose devices both state the feature: streams then carry a service
  // and an encoding byte (service 0, which a State does not look at).
  compression?: Compression;
  // extra makes the connection an extra path for a, as an alternate being
  // measured: new streams from a to b take another (ExtensionLink.primary).
  extra?: boolean;
}

// connect connects a, the dialer, to b, telling both extensions.
export function connect(a: Device, b: Device, o: ConnectOptions = {}): Connection {
  const { sessions, links } = testLinks({
    maxStreams: 64,
    acceptBacklog: 32,
    ...(o.compression && { serviceTimeoutMs: 5_000, compression: o.compression }),
  });
  const [sa, sb] = sessions;
  const open = (s: typeof sa, opts?: StreamOptions) =>
    o.compression ? s.openServiceStream(0, opts?.compress === true) : s.openStream();
  let ended = false;
  const opened = { a: 0, b: 0 };
  const roles = (self: Device, peer: Device) => () =>
    ended || self.role === "none" || peer.role === "none"
      ? undefined
      : { local: self.role as Role, remote: peer.role as Role };
  const ab: ExtensionLink = {
    peer: b.key.slice(),
    dialer: true,
    roles: roles(a, b),
    ...(o.extra && { primary: () => false }),
    openStream: (opts?: StreamOptions) => {
      if (!ab.roles()) throw new Error("not admitted");
      opened.a++;
      return open(sa, opts);
    },
  };
  const ba: ExtensionLink = {
    peer: a.key.slice(),
    dialer: false,
    roles: roles(b, a),
    openStream: (opts?: StreamOptions) => {
      if (!ba.roles()) throw new Error("not admitted");
      opened.b++;
      return open(sb, opts);
    },
  };
  const serve = async (s: typeof sa, d: Device, link: ExtensionLink) => {
    for (;;) {
      let st: Stream;
      try {
        st = await s.acceptStream();
      } catch {
        return;
      }
      d.ext.serve(link, st);
    }
  };
  a.ext.connected?.(ab);
  b.ext.connected?.(ba);
  void serve(sa, a, ab);
  void serve(sb, b, ba);
  return {
    ab,
    ba,
    opened,
    bytes: () => ({ a: links[0].bytes, b: links[1].bytes }),
    end: () => {
      if (ended) return;
      ended = true;
      a.ext.ended?.(ab);
      b.ext.ended?.(ba);
      sa.close();
      sb.close();
    },
  };
}

export const text = new TextEncoder();
export const fromText = new TextDecoder();
