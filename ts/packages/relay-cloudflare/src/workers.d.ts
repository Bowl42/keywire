// The parts of the Workers runtime this Worker uses. The Worker is checked
// against the DOM's types, as the transport it runs is, so that the runtime's
// own typings, which replace the DOM's, do not apply.

interface DurableObjectState {
  readonly storage: {
    get<T>(key: string): Promise<T | undefined>;
    put(key: string, value: unknown): Promise<void>;
    delete(key: string): Promise<boolean>;
    list<T>(options: { prefix: string }): Promise<Map<string, T>>;
    getAlarm(): Promise<number | null>;
    setAlarm(scheduledTime: number): Promise<void>;
  };
  // acceptWebSocket takes a server socket's events, through the object's
  // handlers, for hibernation.
  acceptWebSocket(ws: WebSocket): void;
  getWebSockets(): WebSocket[];
  // blockConcurrencyWhile holds every event until f is done.
  blockConcurrencyWhile<T>(f: () => Promise<T>): Promise<T>;
}

type DurableObjectStub<T> = T & { fetch(req: Request): Promise<Response> };

interface DurableObjectNamespace<T> {
  getByName(name: string): DurableObjectStub<T>;
}

interface ExportedHandler<Env> {
  fetch(req: Request, env: Env): Promise<Response>;
}

declare const WebSocketPair: { new (): { 0: WebSocket; 1: WebSocket } };

interface WebSocket {
  // accept takes a server socket's events on the socket itself, without
  // hibernation.
  accept(): void;
  // An attachment outlives the object's hibernation; at most 16 KiB.
  serializeAttachment(value: unknown): void;
  deserializeAttachment(): unknown;
}

interface ResponseInit {
  webSocket?: WebSocket | null;
}

declare module "cloudflare:workers" {
  export abstract class DurableObject<Env = unknown> {
    protected readonly ctx: DurableObjectState;
    protected readonly env: Env;
    constructor(ctx: DurableObjectState, env: Env);
    fetch?(req: Request): Promise<Response>;
    alarm?(): Promise<void>;
    webSocketMessage?(ws: WebSocket, message: ArrayBuffer | string): Promise<void>;
    webSocketClose?(ws: WebSocket, code: number, reason: string, wasClean: boolean): Promise<void>;
    webSocketError?(ws: WebSocket, error: unknown): Promise<void>;
  }
}
