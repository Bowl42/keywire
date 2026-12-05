import { describe, expect, inject, test } from "vitest";
import { defaultLimits, dial, openServiceStream } from "./conn.ts";
import { dialVia, dialViaRelay } from "./forward.ts";
import {
  Client,
  generateKeypair,
  importKeypair,
  type Keypair,
  pair,
  pairRelay,
  Roster,
  type Stream,
} from "./index.ts";
import type { Backend } from "./noise/backend.ts";
import type { Bytes } from "./noise/crypto.ts";
import { fromHex, useBackend } from "./noise/testutil.ts";
import { dialRelay } from "./relay.ts";
import { verifyStatementProof } from "./roster/state.ts";
import {
  encodeStatement,
  parseStatement,
  StatementError,
  seedSigner,
  signStatement,
} from "./roster/statement.ts";
import { syncRoster } from "./roster-sync/sync.ts";

// STATEMENT_SERVICE is the Go Node's statement check (keywire-peer).
const STATEMENT_SERVICE = 18;
const equal = (a: Uint8Array, b: Uint8Array) =>
  a.length === b.length && a.every((x, i) => x === b[i]);

// INTEROP_APP is the application identifier the interop peers use.
export const INTEROP_APP = "interop";

const echo = inject("echo");
const network = fromHex(echo.network);
const serverKey = fromHex(echo.key);
// The Go forward target registers at a Go Relay and a TypeScript one.
const relays = [
  ["Go", echo.relayURL],
  ["TypeScript", echo.tsRelayURL],
] as const;

async function clientKeypair(): Promise<Keypair> {
  return importKeypair(fromHex(echo.clientPkcs8), fromHex(echo.clientPublic));
}

async function readAll(st: Stream): Promise<Bytes> {
  const parts: Bytes[] = [];
  for (let c = await st.read(); c; c = await st.read()) parts.push(c);
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

// interopSuite runs the tests against the Go peers with backend. Each
// backend has a test file of its own, so that the two run in parallel: the
// backend is global to a file's tests.
export function interopSuite(name: string, backend: Backend): void {
  describe(name, () => {
    useBackend(backend);

    describe("against the Go Node", () => {
      test("echoes a stream larger than the window", async () => {
        const conn = await dial(echo.url, {
          app: INTEROP_APP,
          network,
          keypair: await clientKeypair(),
          remote: serverKey,
        });
        try {
          await conn.probe(3000);
          expect(conn.rtt()).toBeGreaterThan(0);
          const st = conn.openStream();
          const payload = new Uint8Array(300_000).map((_, i) => i * 7);
          void st.write(payload).then(() => st.closeWrite());
          expect(await readAll(st)).toEqual(payload);
        } finally {
          conn.close();
        }
      });

      test("echoes through the widest windows, both ways", async () => {
        const conn = await dial(echo.url, {
          app: INTEROP_APP,
          network,
          keypair: await clientKeypair(),
          remote: serverKey,
          limits: { ...defaultLimits, streamWindow: 16 << 20, connWindow: 64 << 20 },
        });
        try {
          const st = conn.openStream();
          const payload = new Uint8Array(2 << 20).map((_, i) => i * 13);
          void st.write(payload).then(() => st.closeWrite());
          expect(await readAll(st)).toEqual(payload);
        } finally {
          conn.close();
        }
      });

      test.each([3, 10])("the Node resets service %i and keeps echoing", async (service) => {
        const conn = await dial(echo.url, {
          app: INTEROP_APP,
          network,
          keypair: await clientKeypair(),
          remote: serverKey,
        });
        try {
          const rejected = openServiceStream(conn, service);
          await expect(rejected.read()).rejects.toMatchObject({ remote: true });
          const st = conn.openStream();
          await st.write(Uint8Array.of(42));
          await st.closeWrite();
          expect(await readAll(st)).toEqual(Uint8Array.of(42));
        } finally {
          conn.close();
        }
      });

      describe.each(relays)("through the %s Relay", (_relay, relayURL) => {
        test("reaches a Go Node and echoes beyond the window", async () => {
          const keypair = await clientKeypair();
          const credentials = echo.clientCredentials.split(",").map(fromHex);
          const relay = await dialRelay(relayURL, { network, keypair, credentials });
          try {
            await relay.probe(3000);
            expect(relay.rtt()).toBeGreaterThan(0);
            const remote = fromHex(echo.forwardKey);
            const relayed = await dialViaRelay(relay, fromHex(echo.forwardNode), {
              app: INTEROP_APP,
              network,
              keypair,
              remote,
              credentials,
            });
            try {
              await relayed.probe(3000);
              expect(relayed.rtt()).toBeGreaterThan(0);
              const st = relayed.openStream();
              const payload = new Uint8Array(300_000).map((_, i) => i * 7);
              const sent = st.write(payload).then(() => st.closeWrite());
              expect(await readAll(st)).toEqual(payload);
              await sent;
            } finally {
              relayed.close();
            }
            const absent = dialViaRelay(relay, fromHex(echo.key).subarray(0, 16), {
              app: INTEROP_APP,
              network,
              keypair,
              remote: serverKey,
            });
            await expect(absent).rejects.toMatchObject({ code: "unreachable" });
          } finally {
            relay.close();
          }
        });

        test("is dropped without records, never forwarded", async () => {
          const keypair = await clientKeypair();
          // The dialer completes Noise_XX before the Relay sees its records; the
          // Relay then closes without a word.
          const relay = await dialRelay(relayURL, { network, keypair });
          await relay.closed;
          await expect(
            dialViaRelay(relay, fromHex(echo.forwardNode), {
              app: INTEROP_APP,
              network,
              keypair,
              remote: fromHex(echo.forwardKey),
            }),
          ).rejects.toThrow();
        });

        // Pairing signs and checks records at both ends; on a loaded machine
        // it takes longer than the default 5 s.
        test("pairs with a Go Node, then syncs its roster", { timeout: 30_000 }, async () => {
          const keypair = await generateKeypair();
          let code = "";
          const { credentials, records } = await pairRelay(relayURL, fromHex(echo.forwardNode), {
            app: INTEROP_APP,
            network,
            keypair,
            remote: fromHex(echo.forwardKey),
            name: "Test browser",
            secret: fromHex(echo.invite),
            onCode: (value) => {
              code = value;
            },
          });
          expect(code).toMatch(/^\d{6}$/);
          const roster = Roster.open(network, credentials, Date.now());
          expect(roster.admitted(keypair.publicKey, Date.now())?.name).toBe("Test browser");
          // The pairing pulled the Node's roster: its own record is there.
          expect(records.length).toBeGreaterThan(credentials.length);
          const relay = await dialRelay(relayURL, { network, keypair, credentials });
          try {
            const conn = await dialViaRelay(relay, fromHex(echo.forwardNode), {
              app: INTEROP_APP,
              network,
              keypair,
              remote: fromHex(echo.forwardKey),
              credentials,
            });
            const st = conn.openStream();
            void st.write(Uint8Array.of(42)).then(() => st.closeWrite());
            expect(await readAll(st)).toEqual(Uint8Array.of(42));
            conn.close();
          } finally {
            relay.close();
          }
        });

        test("knocks on a Go Node from the same network", async () => {
          const keypair = await generateKeypair();
          let code = "";
          const { credentials } = await pairRelay(relayURL, fromHex(echo.forwardNode), {
            app: INTEROP_APP,
            network,
            keypair,
            remote: fromHex(echo.forwardKey),
            name: "Knocking browser",
            onCode: (value) => {
              code = value;
            },
          });
          expect(code).toMatch(/^\d{6}$/);
          const roster = Roster.open(network, credentials, Date.now());
          expect(roster.admitted(keypair.publicKey, Date.now())?.name).toBe("Knocking browser");
        });

        test("knocks with data the Go Node reads", async () => {
          const knock = async (data: string) =>
            pairRelay(relayURL, fromHex(echo.forwardNode), {
              app: INTEROP_APP,
              network,
              keypair: await generateKeypair(),
              remote: fromHex(echo.forwardKey),
              name: "Knocking browser",
              data: new TextEncoder().encode(data),
            });
          await knock("interop data");
          await expect(knock("other data")).rejects.toThrow();
        });
      });

      test("forwards to a second Go Node and echoes beyond the window", async () => {
        const keypair = await clientKeypair();
        const via = await dial(echo.url, { app: INTEROP_APP, network, keypair, remote: serverKey });
        try {
          const target = fromHex(echo.forwardKey);
          const forwarded = await dialVia(via, {
            app: INTEROP_APP,
            network,
            keypair,
            remote: target,
          });
          try {
            const st = forwarded.openStream();
            const payload = new Uint8Array(300_000).map((_, i) => i * 11);
            const sent = st.write(payload).then(() => st.closeWrite());
            expect(await readAll(st)).toEqual(payload);
            await sent;
          } finally {
            forwarded.close();
          }
          // Neither its own key nor one the Network does not admit is
          // forwarded to.
          for (const remote of [keypair.publicKey, new Uint8Array(32).fill(5)]) {
            const rejected = dialVia(via, { app: INTEROP_APP, network, keypair, remote });
            await expect(rejected).rejects.toMatchObject({ code: "not-admitted" });
          }
        } finally {
          via.close();
        }
      });

      test("exchanges roster records with the Go Node in both directions", async () => {
        const opts = {
          app: INTEROP_APP,
          network,
          keypair: await clientKeypair(),
          remote: serverKey,
        };
        const conn = await dial(echo.url, opts);
        const roster = Roster.open(network, [], Date.now());
        const saved: Uint8Array[][] = [];
        const handle = syncRoster(conn, roster, (records) => saved.push(records));
        try {
          await handle.sync();
          expect(roster.admitted(serverKey, Date.now())?.role).toBe("owner");
          expect(saved.length).toBeGreaterThan(0);
          const courierRecord = fromHex(echo.courierRecord);
          expect(roster.apply([courierRecord], Date.now()).results[0]?.accepted).toBe(true);
          await handle.sync();
          const observer = await dial(echo.url, opts);
          const mirrored = Roster.open(network, [], Date.now());
          const observing = syncRoster(observer, mirrored, () => {});
          try {
            await observing.sync();
            expect(mirrored.records()).toContainEqual(courierRecord);
          } finally {
            observing.close();
            observer.close();
          }
        } finally {
          handle.close();
          conn.close();
        }
      });

      describe("with a Go member", () => {
        const memberKey = fromHex(echo.memberKey);
        const text = (b: Bytes) => new TextDecoder().decode(b);
        const hex = (b: Bytes) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

        // pairedClient pairs a key of its own (other tests' connections
        // share the client key) and keeps it connected to the echo Node.
        async function pairedClient() {
          const keypair = await generateKeypair();
          const { credentials, records } = await pair(echo.url, {
            app: INTEROP_APP,
            network,
            keypair,
            remote: serverKey,
            name: "Member client",
            secret: fromHex(echo.invite),
          });
          const roster = Roster.open(network, records, Date.now());
          const client = new Client({
            app: INTEROP_APP,
            network,
            keypair,
            roster,
            events: null,
          });
          await client.ready(serverKey);
          return { client, keypair, credentials };
        }

        test("a Client reaches it by key through the Go Node", async () => {
          const { client } = await pairedClient();
          try {
            const st = await client.openStream(memberKey);
            expect(client.peers().find((p) => hex(p.key) === echo.memberKey)?.path).toBe(
              "forwarded",
            );
            const payload = new Uint8Array(300_000).map((_, i) => i * 13);
            const sent = st.write(payload).then(() => st.closeWrite());
            expect(await readAll(st)).toEqual(payload);
            await sent;
          } finally {
            client.close();
          }
        });

        test("it reaches a Client by key through the Go Node", async () => {
          const { client, keypair, credentials } = await pairedClient();
          try {
            const direct = await dial(echo.memberURL, {
              app: INTEROP_APP,
              network,
              keypair,
              remote: memberKey,
              credentials,
            });
            const ask = direct.openStream();
            await ask.write(new TextEncoder().encode("call back"));
            await ask.closeWrite();
            expect(text(await readAll(ask))).toBe("ok");
            direct.close();
            // The echo Node greets the Client too; the member's stream
            // comes over a connection it forwarded.
            for (;;) {
              const incoming = await client.acceptStream();
              if (hex(incoming.peer) !== echo.memberKey) continue;
              expect(text(await readAll(incoming.stream))).toBe("hello from member");
              break;
            }
            expect(client.peers().find((p) => hex(p.key) === echo.memberKey)?.path).toBe(
              "forwarded",
            );
          } finally {
            client.close();
          }
        });
      });

      test("a Client syncs its roster with the Node it connects to, and keeps it", async () => {
        const keypair = await generateKeypair();
        const { credentials, records } = await pair(echo.url, {
          app: INTEROP_APP,
          network,
          keypair,
          remote: serverKey,
          name: "Syncing client",
          secret: fromHex(echo.invite),
        });
        // It starts with its credentials alone: the rest comes by sync.
        const saved: Uint8Array[][] = [];
        const client = new Client({
          app: INTEROP_APP,
          network,
          keypair,
          roster: Roster.open(network, credentials, Date.now()),
          saveRoster: async (r) => {
            saved.push(r);
          },
          events: null,
          passive: true,
        });
        try {
          await client.connect(echo.url, serverKey);
          await client.syncRoster(serverKey);
          // Other tests pair devices meanwhile: what was pulled is kept, at
          // least.
          const kept = () => new Set((saved.at(-1) ?? []).map(String));
          await expect.poll(() => records.every((r) => kept().has(String(r)))).toBe(true);
          expect(client.peers().map((p) => p.path)).toEqual(["direct"]);
        } finally {
          client.close();
        }
      });

      test("a Client reaches the Node it finds in the roster, either way", async () => {
        // A key of its own: other tests' connections share the client key.
        const keypair = await generateKeypair();
        let code = "";
        const { records } = await pair(echo.url, {
          app: INTEROP_APP,
          network,
          keypair,
          remote: serverKey,
          name: "Client device",
          secret: fromHex(echo.invite),
          onCode: (value) => {
            code = value;
          },
        });
        // The pairing pulled the roster, which says where the Node is.
        const roster = Roster.open(network, records, Date.now());
        const client = new Client({
          app: INTEROP_APP,
          network,
          keypair,
          roster,
          events: null,
        });
        try {
          await client.ready(serverKey);
          expect(client.peers().map((p) => p.path)).toEqual(["direct"]);
          // The Node greets the device as it connects again.
          const greeting = await client.acceptStream();
          expect(greeting.peer).toEqual(serverKey);
          expect(new TextDecoder().decode(await readAll(greeting.stream))).toBe(code);
          const st = await client.openStream(serverKey);
          void st.write(new TextEncoder().encode("through the client")).then(() => st.closeWrite());
          expect(new TextDecoder().decode(await readAll(st))).toBe("through the client");
        } finally {
          client.close();
        }
      });

      test("accepts a stream the Node opens", async () => {
        const conn = await dial(echo.url, {
          app: INTEROP_APP,
          network,
          keypair: await clientKeypair(),
          remote: serverKey,
        });
        try {
          const st = await conn.acceptStream();
          expect(new TextDecoder().decode(await readAll(st))).toBe("hello from node");
        } finally {
          conn.close();
        }
      });

      test("a key the Node does not admit gets no connection", async () => {
        await expect(
          dial(echo.url, {
            app: INTEROP_APP,
            network,
            keypair: await generateKeypair(),
            remote: serverKey,
          }),
        ).rejects.toThrow(/handshake/);
      });

      test("another network gets no connection", async () => {
        const other = new Uint8Array(32).fill(9);
        await expect(
          dial(echo.url, {
            app: INTEROP_APP,
            network: other,
            keypair: await clientKeypair(),
            remote: serverKey,
          }),
        ).rejects.toThrow(/handshake/);
      });

      test("a Node with an unexpected key is rejected", async () => {
        const wrong = (await generateKeypair()).publicKey;
        await expect(
          dial(echo.url, {
            app: INTEROP_APP,
            network,
            keypair: await clientKeypair(),
            remote: wrong,
          }),
        ).rejects.toThrow(/handshake/);
      });

      test("pairs stating a signing key, whose statements the Go Node verifies", async () => {
        const keypair = await generateKeypair();
        const signer = seedSigner(crypto.getRandomValues(new Uint8Array(32)));
        const { credentials, records } = await pair(echo.url, {
          app: INTEROP_APP,
          network,
          keypair,
          remote: serverKey,
          name: "Signing browser",
          secret: fromHex(echo.invite),
          signer,
        });
        const roster = Roster.open(network, records, Date.now());
        const self = roster.members(Date.now()).find((m) => equal(m.noiseKey, keypair.publicKey));
        expect(self?.signingKey).toEqual(signer.publicKey);
        const conn = await dial(echo.url, {
          app: INTEROP_APP,
          network,
          keypair,
          remote: serverKey,
          credentials,
        });
        const check = async (b: Bytes) => {
          const st = openServiceStream(conn, STATEMENT_SERVICE);
          await st.write(b);
          await st.closeWrite();
          return new TextDecoder().decode(await readAll(st));
        };
        try {
          const st = await signStatement(signer, network, "interop.check", Uint8Array.of(1, 2));
          const key = Array.from(keypair.publicKey, (x) => x.toString(16).padStart(2, "0")).join(
            "",
          );
          expect(await check(encodeStatement(st))).toBe(`ok 1 ${key}`);
          const other = await signStatement(signer, network, "interop.other", Uint8Array.of(1));
          expect(await check(encodeStatement(other))).toBe("error purpose");
          const forged = encodeStatement(st);
          forged[40] = forged[40]! ^ 1;
          expect(await check(forged)).toBe("error signature");
          const stranger = seedSigner(crypto.getRandomValues(new Uint8Array(32)));
          const unknown = await signStatement(stranger, network, "interop.check", new Uint8Array());
          expect(await check(encodeStatement(unknown))).toBe("error not_signer");
        } finally {
          conn.close();
        }
        // The Go owner's statement verifies against this roster, and from
        // its proof alone.
        const owner = parseStatement(fromHex(echo.ownerStatement));
        expect(roster.verifyStatement(owner, "interop.check", Date.now()).role).toBe("owner");
        const proof = echo.ownerProof.split(",").map(fromHex);
        expect(verifyStatementProof(network, owner, "interop.check", proof, Date.now()).role).toBe(
          "owner",
        );
        proof[0]![proof[0]!.length - 1]! ^= 1;
        expect(() =>
          verifyStatementProof(network, owner, "interop.check", proof, Date.now()),
        ).toThrow(StatementError);
      });

      test("a device paired with the invite secret is admitted from then on", async () => {
        const keypair = await generateKeypair();
        await expect(
          dial(echo.url, { app: INTEROP_APP, network, keypair, remote: serverKey }),
        ).rejects.toThrow(/handshake/);
        let code = "";
        const { credentials } = await pair(echo.url, {
          app: INTEROP_APP,
          network,
          keypair,
          remote: serverKey,
          name: "Test browser",
          secret: fromHex(echo.invite),
          onCode: (value) => {
            code = value;
          },
        });
        expect(code).toMatch(/^\d{6}$/);
        const paired = await dial(echo.url, {
          app: INTEROP_APP,
          network,
          keypair,
          remote: serverKey,
          credentials,
        });
        try {
          // The Node greets the device it paired with the code, as it
          // connects again.
          const greeting = await paired.acceptStream();
          expect(new TextDecoder().decode(await readAll(greeting))).toBe(code);
          const st = paired.openStream();
          void st.write(new TextEncoder().encode("paired")).then(() => st.closeWrite());
          expect(new TextDecoder().decode(await readAll(st))).toBe("paired");
        } finally {
          paired.close();
        }
        expect(
          Roster.open(network, credentials, Date.now()).admitted(keypair.publicKey, Date.now())
            ?.name,
        ).toBe("Test browser");
        expect(credentials.length).toBeGreaterThan(0);
        expect(credentials.length).toBeLessThanOrEqual(16);
        await expect(
          dial(echo.freshURL, { app: INTEROP_APP, network, keypair, remote: serverKey }),
        ).rejects.toThrow(/handshake/);
        const tampered = credentials.map((record) => {
          const copy = record.slice();
          copy[1] = copy[1]! ^ 1;
          return copy;
        });
        await expect(
          dial(echo.freshURL, {
            app: INTEROP_APP,
            network,
            keypair,
            remote: serverKey,
            credentials: tampered,
          }),
        ).rejects.toThrow(/handshake/);
        const admitted = await dial(echo.freshURL, {
          app: INTEROP_APP,
          network,
          keypair,
          remote: serverKey,
          credentials,
        });
        const stream = admitted.openStream();
        await stream.write(Uint8Array.of(42));
        await stream.closeWrite();
        expect(await readAll(stream)).toEqual(Uint8Array.of(42));
        admitted.close();
        const stranger = await generateKeypair();
        await expect(
          dial(echo.freshURL, {
            app: INTEROP_APP,
            network,
            keypair: stranger,
            remote: serverKey,
            credentials,
          }),
        ).rejects.toThrow(/handshake/);
        await expect(
          dial(echo.freshURL, {
            app: INTEROP_APP,
            network,
            keypair: stranger,
            remote: serverKey,
            credentials: [Uint8Array.of(1, 2, 3)],
          }),
        ).rejects.toThrow(/handshake/);
        const again = await dial(echo.url, {
          app: INTEROP_APP,
          network,
          keypair,
          remote: serverKey,
        });
        again.close();
      });

      test("a wrong pairing secret or an unexpected Node fails", async () => {
        const keypair = await generateKeypair();
        const wrong = new Uint8Array(32).fill(1);
        await expect(
          pair(echo.url, {
            name: "Test browser",
            app: INTEROP_APP,
            network,
            keypair,
            remote: serverKey,
            secret: wrong,
          }),
        ).rejects.toThrow(/pairing/);
        const otherKey = (await generateKeypair()).publicKey;
        await expect(
          pair(echo.url, {
            name: "Test browser",
            app: INTEROP_APP,
            network,
            keypair,
            remote: otherKey,
            secret: fromHex(echo.invite),
          }),
        ).rejects.toThrow(/not the invited device/);
      });
    });
  });
}
