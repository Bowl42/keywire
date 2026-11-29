// Runs the Worker in local workerd and two Go echo peers, of two Networks,
// whose forward targets register at it; hands their addresses, keys and the
// client identities to the tests.
import { type ChildProcess, spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import type { TestProject } from "vitest/node";
import type { TestHarness } from "wrangler";
import { peerBinary, removePeerBinary } from "../../keywire/test/peer-binary.ts";
import { startWorker } from "./start-worker.ts";

export interface Peer {
  network: string;
  forwardKey: string;
  forwardNode: string;
  clientCredentials: string;
  guestShare: string;
  // With -discovery-relay, the first peer's listing (see keywire's
  // test/echo-peer.ts).
  listedKey?: string;
  listedNetwork?: string;
  listedCode?: string;
  listedReach?: string;
  listedNearby?: string;
}

export interface WorkerWorld {
  url: string;
  peers: Peer[];
  clientPkcs8: string;
  clientPublic: string;
  guestPkcs8: string;
  guestPublic: string;
}

declare module "vitest" {
  export interface ProvidedContext {
    worker: WorkerWorld;
  }
}

const hex = (b: ArrayBuffer) => Buffer.from(b).toString("hex");

let harness: TestHarness | undefined;
const children: ChildProcess[] = [];

async function keypair() {
  const k = (await crypto.subtle.generateKey({ name: "X25519" }, true, [
    "deriveBits",
  ])) as CryptoKeyPair;
  return {
    pkcs8: hex(await crypto.subtle.exportKey("pkcs8", k.privateKey)),
    public: hex(await crypto.subtle.exportKey("raw", k.publicKey)),
  };
}

export async function setup(project: TestProject): Promise<void> {
  const client = await keypair();
  const guest = await keypair();
  const worker = await startWorker({ DISCOVERY: "on" });
  harness = worker.harness;

  const bin = peerBinary();
  const peers: Peer[] = [];
  // Two Go peers, each of a Network of its own.
  for (let i = 0; i < 2; i++) {
    const invite = hex(crypto.getRandomValues(new Uint8Array(32)).buffer);
    const args = ["-allow", client.public, "-invite", invite, "-relay", worker.url];
    // The loopback secret beside the binary, removed with it, not in the
    // user's cache directory.
    args.push("-loopback-secret", join(dirname(bin), "loopback-secret"));
    // The first lists a Node at the Worker, which serves discovery.
    if (i === 0) args.push("-discovery-relay", worker.url);
    const child = spawn(bin, [...args, "-guest", guest.public], {
      stdio: ["ignore", "pipe", "inherit"],
    });
    children.push(child);
    const line = await new Promise<string>((resolve, reject) => {
      child.once("exit", (code) => reject(new Error(`keywire-peer exited with ${code}`)));
      createInterface({ input: child.stdout! }).once("line", resolve);
    });
    peers.push(JSON.parse(line) as Peer);
  }
  project.provide("worker", {
    url: worker.url,
    peers,
    clientPkcs8: client.pkcs8,
    clientPublic: client.public,
    guestPkcs8: guest.pkcs8,
    guestPublic: guest.public,
  });
}

export async function teardown(): Promise<void> {
  for (const child of children) child.kill();
  await harness?.close();
  removePeerBinary();
}
