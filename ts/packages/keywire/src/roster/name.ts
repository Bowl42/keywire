import { validName as validNameBytes } from "./scan.ts";

// validName reports whether name may name a device or a Network: the rule
// every record name follows (spec/identity.md).
export function validName(name: string): boolean {
  return name.isWellFormed() && validNameBytes(new TextEncoder().encode(name));
}
