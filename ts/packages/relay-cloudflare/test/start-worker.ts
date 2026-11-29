import { createTestHarness } from "wrangler";

const app = new URL("..", import.meta.url).pathname;

// startWorker runs the Worker in local workerd, with vars over its
// configuration and storage of its own, and returns its ws:// URL.
export async function startWorker(vars: Record<string, string>) {
  process.env.WRANGLER_SEND_METRICS = "false";
  const harness = createTestHarness({
    root: app,
    workers: [{ configPath: "./wrangler.jsonc", vars }],
  });
  const { url } = await harness.listen();
  return { harness, url: url.toString().replace(/^http/, "ws") };
}
