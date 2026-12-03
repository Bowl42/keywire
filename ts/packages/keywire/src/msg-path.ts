import type { Bytes } from "./noise/crypto.ts";

export interface MsgPath {
  // webrtc identifies a path carried by a WebRTC data channel.
  readonly webrtc?: boolean;
  read(): Promise<Bytes>;
  tryRead(): Bytes | undefined;
  send(message: Bytes): void;
  readonly pending: number;
  close(): void;
  set onError(handler: (err: Error) => void);
}
