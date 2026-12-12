import { expect } from "vitest";
import { type Conn, openServiceStream, registerService } from "../conn.ts";
import type { Stream } from "../mux/stream.ts";
import { type Bytes, concat, type Keypair } from "../noise/crypto.ts";
import { Handshake } from "../noise/handshake.ts";
import { Link, type Transport } from "./transit-link.ts";
import type { TerminalPins } from "./transit-policy.ts";

const ok = Uint8Array.of(1);
export async function register(conn: Conn, id: Bytes, delivery: (s: Stream) => void) {
  const st = openServiceStream(conn, 10);
  await st.write(id);
  expect(await st.read()).toEqual(ok);
  registerService(conn, 11, delivery);
  await st.write(ok);
  expect(await st.read()).toEqual(ok);
  await st.closeWrite();
  expect(await st.read()).toBeNull();
}

export async function circuit(
  path: Transport & { close(): void },
  pins: TerminalPins,
  first: Keypair,
  caller: Keypair,
  node: Bytes,
  nonce: number,
  hello: Bytes,
  guest = false,
) {
  const expiry = new Uint8Array(8);
  new DataView(expiry.buffer).setBigUint64(0, BigInt(Date.now() + 12000));
  const ticket = concat(
    node,
    new Uint8Array(16).fill(nonce),
    expiry,
    caller.publicKey,
    Uint8Array.of(guest ? 1 : 0),
  );
  const links: Link[] = [];
  const close = () => {
    for (const l of links) l.close();
    path.close();
  };
  async function dial(transport: Transport, key: Keypair, stage: number) {
    const hs = await Handshake.create({
      pattern: "IK",
      initiator: true,
      static: key,
      remoteStatic: pins.key,
      prologue: concat(pins.binding, Uint8Array.of(stage), ticket),
    });
    await transport.send(concat(ticket, await hs.writeMessage(new Uint8Array())));
    await hs.readMessage(await transport.read());
    const link = new Link(transport, hs, close, stage === 2 ? 16384 : 16364);
    links.push(link);
    return link;
  }
  const outer = await dial(path, first, 2);
  await outer.write(ok);
  expect(await outer.exact(1)).toEqual(ok);
  const inner = await dial(outer.nested(), caller, 3);
  await inner.nested().send(hello);
  return { inner, close };
}
