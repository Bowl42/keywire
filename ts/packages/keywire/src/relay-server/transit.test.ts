import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { expect, test } from "vitest";
import { concat, generateKeypair } from "../noise/crypto.ts";
import { Relay } from "./relay.ts";
import { TRANSIT, terminalPins } from "./transit-policy.ts";

test("only the pinned Network of a live terminal accepts a circuit", async () => {
  const key = await generateKeypair();
  const text = (s: string) => new TextEncoder().encode(s);
  const int = (n: number) => {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, BigInt(n));
    return b;
  };
  const seed = new Uint8Array(32).fill(7);
  const network = new Uint8Array(32).fill(1);
  const binding = concat(
    text(`${TRANSIT}\0`),
    network,
    text("wss://a.example/\0"),
    new Uint8Array(64).fill(4),
    int(2),
    text("wss://b.example/\0"),
    key.publicKey,
    ed25519.getPublicKey(seed),
    int(3),
  );
  const signed = (seconds: number, role = 2) => {
    const raw = concat(
      sha256(binding),
      Uint8Array.of(role, 138),
      int(Math.floor(Date.now() / 1000) + seconds),
    );
    return concat(raw, ed25519.sign(raw, seed));
  };
  const m = signed(3600);
  const terminal = terminalPins(binding, m);
  expect(terminal.host).toBe("b.example");
  expect(terminal.generation).toBe(3n);
  const relay = new Relay({ keypair: key, terminal });
  const path = `/${terminal.scope}`;
  const admission = relay.admit(path, undefined, true);
  expect(admission.ok).toBe(true);
  if (admission.ok) admission.cancel();
  expect(relay.admit(`/${"ab".repeat(32)}`, undefined, true).ok).toBe(false);
  relay.close();
  const legacy = new Relay({ keypair: key });
  expect(legacy.admit(path, undefined, true).ok).toBe(false);
  legacy.close();
  for (const wrong of [signed(-1), signed(90000), signed(100, 1), m.slice(1)]) {
    expect(() => terminalPins(binding, wrong)).toThrow();
  }
  m[60] = m[60]! ^ 1;
  expect(() => terminalPins(binding, m)).toThrow();
});
