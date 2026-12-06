import type { Backend } from "./backend.ts";
import { noble } from "./noble.ts";
import { webcrypto } from "./webcrypto.ts";
import { webcryptoNoble } from "./webcrypto-noble.ts";

let backend = selectBackend(globalThis.crypto?.subtle);

export function selectBackend(subtle: SubtleCrypto | undefined): Backend {
  if (!subtle) return noble;
  const available = subtle;
  const native = webcrypto(available);
  let selected: Promise<Backend> | undefined;
  function select(): Promise<Backend> {
    // Lazy and shared by every X25519 operation on this backend. The native
    // generator already bounds retries for WebKit's OperationError quirk.
    if (selected) return selected;
    selected = native.generateKeypair().then(
      () => native,
      (error: unknown) => {
        if (error instanceof Object && "name" in error && error.name === "NotSupportedError") {
          return webcryptoNoble(available, native);
        }
        throw error;
      },
    );
    return selected;
  }
  return {
    ...native,
    generateKeypair: async () => (await select()).generateKeypair(),
    importPkcs8: async (key) => (await select()).importPkcs8(key),
    generateSealedKeypair: async () => (await select()).generateSealedKeypair(),
    openWrappedKeypair: async (record) => (await select()).openWrappedKeypair(record),
  };
}

export function getBackend(): Backend {
  return backend;
}

// Tests switch the default without changing globals. Existing states keep
// their backend and key handles, including across asynchronous operations.
export function setBackendForTest(next: Backend): () => void {
  const previous = backend;
  backend = next;
  return () => {
    backend = previous;
  };
}
