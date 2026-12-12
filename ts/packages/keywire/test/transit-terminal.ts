import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

if (process.env.KEYWIRE_WORKERD === "1") {
  // Go closes stdin and kills its direct child together. Let the harness
  // see EOF on the inherited pipe and shut down its workerd processes.
  const worker = new URL("../../relay-cloudflare/", import.meta.url);
  execFileSync(process.execPath, [fileURLToPath(new URL("test/interop.ts", worker))], {
    cwd: worker,
    stdio: "inherit",
  });
} else await import("./transit-node.ts");
