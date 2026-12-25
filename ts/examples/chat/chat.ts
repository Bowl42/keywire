// Joins a chat that go/examples/chat hosts: pairs with the host using its
// invite, directly if it can reach it, else through the relay the host
// registered at, then reaches the host by its key and sends each line typed
// and prints each line received.
//
//   pnpm start <invite> [name]
import {
  type Bytes,
  Client,
  generateKeypair,
  type PairOptions,
  type PairResult,
  pair,
  pairRelay,
  Roster,
  type Stream,
} from "@openvandra/keywire";

// APP must match the host's application identifier.
const APP = "example.chat";
// MAX_LINE bounds one line of chat.
const MAX_LINE = 4096;

// Invite is what the host prints, as base64url JSON.
interface Invite {
  url: string;
  relay?: string;
  network: string;
  key: string;
  node: string;
  secret: string;
}

const [encoded, name = "TypeScript"] = process.argv.slice(2);
if (!encoded) {
  console.error("usage: pnpm start <invite> [name]");
  process.exit(2);
}
const invite = JSON.parse(Buffer.from(encoded, "base64url").toString()) as Invite;

const opts: PairOptions = {
  app: APP,
  network: fromHex(invite.network, 32),
  keypair: await generateKeypair(),
  remote: fromHex(invite.key, 32),
  secret: fromHex(invite.secret, 32),
  name,
  onCode: (code) => console.log(`Code: ${code}. Confirm it on the host.`),
};

const client = await join();
console.log("Joined. Type a line to send it.");
const st = await client.openStream(opts.remote);
void printLines(st).then(() => {
  console.log("The host left.");
  process.exit(0);
});
for await (const line of lines(process.stdin))
  await st.write(new TextEncoder().encode(`${line}\n`));
await st.closeWrite();
client.close();

// join pairs directly, else through the relay, then runs a Client as the
// device the host now admits, with the roster the pairing pulled. The
// host's record names its relay, which the Client reaches it through; its
// address is the invite's, which the Client is given if it answered. A
// direct attempt that fails before the handshake leaves the invite unused.
async function join(): Promise<Client> {
  const { app, network, keypair, remote } = opts;
  let paired: PairResult;
  let direct = true;
  try {
    console.log(`Joining ${invite.url}...`);
    paired = await pair(invite.url, opts);
  } catch (error) {
    if (!invite.relay) throw error;
    console.log(`No direct path (${(error as Error).message}); joining through ${invite.relay}...`);
    paired = await pairRelay(invite.relay, fromHex(invite.node, 16), opts);
    direct = false;
  }
  const roster = Roster.open(network, paired.records, Date.now());
  const client = new Client({ app, network, keypair, roster });
  if (direct) await client.connect(invite.url, remote);
  return client;
}

async function printLines(st: Stream): Promise<void> {
  const decoder = new TextDecoder();
  let pending = "";
  for (let chunk = await st.read(); chunk; chunk = await st.read()) {
    pending += decoder.decode(chunk, { stream: true });
    const parts = pending.split("\n");
    pending = parts.pop() ?? "";
    for (const line of parts) console.log(line);
    if (pending.length > MAX_LINE) throw new Error("line too long");
  }
}

// lines yields what in carries a line at a time, refusing longer lines
// than MAX_LINE.
async function* lines(input: AsyncIterable<Buffer>): AsyncGenerator<string> {
  let pending = "";
  for await (const chunk of input) {
    pending += chunk.toString();
    const parts = pending.split("\n");
    pending = parts.pop() ?? "";
    yield* parts;
    if (pending.length > MAX_LINE) throw new Error("line too long");
  }
  if (pending) yield pending;
}

function fromHex(s: string, size: number): Bytes {
  const b = Buffer.from(s, "hex");
  if (b.length !== size) throw new Error("invalid invite");
  return new Uint8Array(b);
}
