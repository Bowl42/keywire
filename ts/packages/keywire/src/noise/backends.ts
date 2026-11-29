import type { Backend } from "./backend.ts";
import { noble } from "./noble.ts";
import { webcrypto } from "./webcrypto.ts";

let backend = selectBackend(globalThis.crypto?.subtle);

export function selectBackend(subtle: SubtleCrypto | undefined): Backend {
  return subtle ? webcrypto(subtle) : noble;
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
