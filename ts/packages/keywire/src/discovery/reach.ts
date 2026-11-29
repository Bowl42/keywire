// Reach codes (spec/discovery.md), shared by a browser's side of discovery
// and a relay's.

// REACH_ALPHABET holds a reach code's characters, REACH_LEN its length.
export const REACH_ALPHABET = "23456789ABCDEFGHJKMNPQRSTVWXYZ";
export const REACH_LEN = 8;

// normalizeReach reads a code as a person types it: either case (ASCII
// letters only are upper-cased), with spaces or dashes. It returns "" for
// anything that is not then a reach code.
export function normalizeReach(typed: string): string {
  let code = "";
  // It stops at the first character that cannot be one, so that it builds
  // nothing for longer input.
  for (let i = 0; i < typed.length; i++) {
    let c = typed.charCodeAt(i);
    if (c === 0x20 || c === 0x2d) continue;
    if (c >= 0x61 && c <= 0x7a) c -= 0x20;
    const ch = String.fromCharCode(c);
    if (code.length === REACH_LEN || !REACH_ALPHABET.includes(ch)) return "";
    code += ch;
  }
  return code.length === REACH_LEN ? code : "";
}

// validReach reports whether code is a reach code as sent: REACH_LEN
// characters of REACH_ALPHABET.
export function validReach(code: string): boolean {
  if (code.length !== REACH_LEN) return false;
  for (const c of code) if (!REACH_ALPHABET.includes(c)) return false;
  return true;
}
