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

export function improvesPath(current: NodeConnection, candidate: NodeConnection): boolean {
  if (isDirect(current.path)) return false;
  if (isDirect(candidate.path)) return true;
  const before = current.conn.rtt();
  const after = candidate.conn.rtt();
  return before > 0 && after > 0 && after < before * 0.7 && before - after > 20;
}
