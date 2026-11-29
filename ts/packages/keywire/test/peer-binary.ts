// The interop peer the tests run against: KEYWIRE_PEER, the path of any
// implementation's peer (see interop/README.md), else the Go one, built here.
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

let dir: string | undefined;

export function peerBinary(): string {
  const given = process.env.KEYWIRE_PEER;
  if (given) return given;
  // Build first: killing `go run` would leave the compiled child running.
  dir ??= mkdtempSync(join(tmpdir(), "keywire-peer-"));
  const bin = join(dir, "keywire-peer");
  execFileSync("go", ["build", "-o", bin, "./cmd/keywire-peer"], {
    cwd: new URL("../../../../go", import.meta.url).pathname,
    stdio: "inherit",
  });
  return bin;
}

export function removePeerBinary(): void {
  if (dir) rmSync(dir, { recursive: true, force: true });
  dir = undefined;
}
