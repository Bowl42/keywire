import type { Conn } from "../conn.ts";

// A peer-to-peer path is as direct as a WebSocket to one of the Node's
// endpoints, but set up over another of its paths.
export type NodePath = "direct" | "peer-to-peer" | "forwarded" | "relayed";

export const isDirect = (path: NodePath | undefined): boolean =>
  path === "direct" || path === "peer-to-peer";

export interface NodeConnection {
  conn: Conn;
  path: NodePath;
  relay?: string;
  // carrier is the connection to the Node it was forwarded through.
  carrier?: Conn;
}

// usableEndpoints are the WebSocket URLs among endpoints. A plain ws:// one
// is tried from an https page too: Chromium opens it, and a browser that
// refuses it fails at once.
export function usableEndpoints(endpoints: string[]): string[] {
  return [...new Set(endpoints)].filter((endpoint) => {
    try {
      const url = new URL(endpoint);
      return url.protocol === "wss:" || url.protocol === "ws:";
    } catch {
      return false;
    }
  });
}

// pathRank ranks a path by class, as both ends see it (spec/paths.md):
// direct above forwarded, forwarded above relayed.
export const pathRank = (path: NodePath): number =>
  isDirect(path) ? 3 : path === "forwarded" ? 2 : 1;

// improvesPath says candidate is of a better class than current. Among
// paths of a class, new streams move by measured round trip alone, once
// one is clearly faster through a window (measured.ts): never at once.
export function improvesPath(current: NodeConnection, candidate: NodeConnection): boolean {
  return pathRank(candidate.path) > pathRank(current.path);
}
