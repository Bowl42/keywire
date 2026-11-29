import type { Stream } from "../mux/stream.ts";
import { type Bytes, concat } from "../noise/crypto.ts";

// SERVICE_TIMEOUT_MS bounds how long a service stream may take to say what
// it wants.
export const SERVICE_TIMEOUT_MS = 5_000;

// readAtLeast reads until n bytes have come, and returns all that came.
export async function readAtLeast(st: Stream, n: number): Promise<Bytes> {
  let got: Bytes = new Uint8Array(0);
  while (got.length < n) {
    const chunk = await st.read();
    if (chunk === null) throw new Error("keywire: service stream ended early");
    got = concat(got, chunk);
  }
  return got;
}
