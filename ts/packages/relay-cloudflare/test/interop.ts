import { generateKeyPairSync } from "node:crypto";
import { createInterface } from "node:readline";
import { createTestHarness } from "wrangler";

process.env.WRANGLER_SEND_METRICS = "false";
const pair = generateKeyPairSync("x25519");
const publicKey = pair.publicKey.export({ format: "der", type: "spki" }).subarray(-32);
const pkcs8 = pair.privateKey.export({ format: "der", type: "pkcs8" });
const configPath = "./loopback.jsonc";
const harness = createTestHarness({ root: import.meta.dirname, workers: [{ configPath }] });
try {
  const { url } = await harness.listen();
  console.log(url.toString().replace(/^http/, "ws"), publicKey.toString("hex"));
  for await (const line of createInterface({ input: process.stdin })) {
    const { binding, manifest } = JSON.parse(line);
    const vars = {
      TRANSIT_BINDING: binding,
      TRANSIT_MANIFEST: manifest,
      PAIR: JSON.stringify({
        pkcs8: pkcs8.toString("base64"),
        publicKey: publicKey.toString("base64"),
      }),
    };
    await harness.update((opts) => ({ ...opts, workers: [{ configPath, vars }] }));
    console.log("ready");
  }
} finally {
  await harness.close();
}
