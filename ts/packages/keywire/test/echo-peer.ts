// Starts the Go keywire-peer, and the TypeScript Relay its forward
// target registers at, for interop tests and hands their addresses, keys and
// a client identity to the tests (Node and browser alike).
import { type ChildProcess, spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import type { TestProject } from "vitest/node";
import { startIncompatible } from "./incompatible-server.ts";
import { peerBinary, removePeerBinary } from "./peer-binary.ts";
import { startRelay } from "./ws-relay.ts";

export interface EchoPeer {
  domain: string;
  domainURL: string;
  domainNetwork: string;
  domainKey: string;
  domainGenesisKey: string;
  domainCredentials: string;
  domainInvite: string;
  domainInviteSeed: string;
  url: string;
  freshURL: string;
  key: string;
  forwardKey: string;
  forwardNode: string;
  network: string;
  courierRecord: string;
  // ownerStatement is a statement the echo Node's owner signed, and
  // ownerProof its signer proof, comma-separated hex records.
  ownerStatement: string;
  ownerProof: string;
  relayURL: string;
  forwardRelays: string;
  // memberKey is a Go member's, connected to the echo Node, which it
  // reaches at memberURL too.
  memberKey: string;
  memberURL: string;
  // discoveryURL is a Go Relay serving discovery, at which the fresh Node
  // listed itself nearby with reachCode and info "interop".
  discoveryURL: string;
  reachCode: string;
  // plainURL is a Node of the Network stating no features, as an
  // implementation without compression.
  plainURL: string;
  // tsRelayURL is the TypeScript Relay's, which serves discovery: a Go
  // Node of a Network of its own, named "Interop home", listed itself there
  // nearby with listedCode and info "listed", and the Go client found
  // listedReach by the code and listedNearby (key/networkName/info, comma
  // separated) nearby.
  tsRelayURL: string;
  listedKey: string;
  listedNetwork: string;
  listedCode: string;
  listedReach: string;
  listedNearby: string;
  // clientCredentials are the client's records, hex, comma separated.
  clientCredentials: string;
  clientPkcs8: string;
  clientPublic: string;
  // invite is a pairing secret the peer accepts.
  invite: string;
  // guestShare is the share the forward target signed for the anonymous
  // guest whose keys are guestPkcs8 and guestPublic.
  guestShare: string;
  guestPkcs8: string;
  guestPublic: string;
  // The revocation Node serves Network guests: a guest of any Network
  // redeems revocationInvite, whose key's seed is revocationInviteSeed, for
  // a share of its own.
  revocationURL: string;
  revocationKey: string;
  revocationNetwork: string;
  revocationInvite: string;
  revocationInviteSeed: string;
}

declare module "vitest" {
  export interface ProvidedContext {
    echo: EchoPeer;
    // peerBinary is the interop peer's path, for Node tests that run it in
    // another mode.
    peerBinary: string;
  }
}

const hex = (b: ArrayBuffer) => Buffer.from(b).toString("hex");

let child: ChildProcess | undefined;
let relay: Awaited<ReturnType<typeof startRelay>> | undefined;
let incompatible: Awaited<ReturnType<typeof startIncompatible>> | undefined;

async function keypair(): Promise<{ pkcs8: string; public: string }> {
  const k = (await crypto.subtle.generateKey({ name: "X25519" }, true, [
    "deriveBits",
  ])) as CryptoKeyPair;
  return {
    pkcs8: hex(await crypto.subtle.exportKey("pkcs8", k.privateKey)),
    public: hex(await crypto.subtle.exportKey("raw", k.publicKey)),
  };
}

export async function setup(project: TestProject): Promise<void> {
  const { pkcs8: clientPkcs8, public: clientPublic } = await keypair();
  const guest = await keypair();

  const bin = peerBinary();
  project.provide("peerBinary", bin);
  const invite = hex(crypto.getRandomValues(new Uint8Array(32)).buffer);
  relay = await startRelay();
  incompatible = await startIncompatible();
  project.provide("incompatibleURL", incompatible.url);
  // The peer keeps its loopback secret beside its binary, removed with it,
  // not in the user's cache directory.
  const args = ["-allow", clientPublic, "-invite", invite, "-relay", relay.url];
  args.push("-loopback-secret", join(dirname(bin), "loopback-secret"));
  args.push("-discovery-relay", relay.url);
  // State interop requires Go-opened traced syncs; startup must fail if
  // the fixture cannot provide them.
  args.push("-state-trace");
  child = spawn(bin, [...args, "-guest", guest.public], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  const line = await new Promise<string>((resolve, reject) => {
    child!.once("exit", (code) => reject(new Error(`keywire-peer exited with ${code}`)));
    createInterface({ input: child!.stdout! }).once("line", resolve);
  });
  const peer = JSON.parse(line) as Omit<
    EchoPeer,
    "clientPkcs8" | "clientPublic" | "invite" | "tsRelayURL" | "guestPkcs8" | "guestPublic"
  >;
  project.provide("echo", {
    ...peer,
    clientPkcs8,
    clientPublic,
    invite,
    tsRelayURL: relay.url,
    guestPkcs8: guest.pkcs8,
    guestPublic: guest.public,
  });
}

export function teardown(): void {
  child?.kill();
  relay?.close();
  incompatible?.close();
  removePeerBinary();
}
