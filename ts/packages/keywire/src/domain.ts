// Signature namespaces contain 1 to 64 printable ASCII bytes without spaces.
export const MAX_DOMAIN = 64;
export const DEFAULT_DOMAIN = "keywire";

export function resolveDomain(domain: string = DEFAULT_DOMAIN): string {
  if (
    typeof domain !== "string" ||
    domain.length < 1 ||
    domain.length > MAX_DOMAIN ||
    /[^\x21-\x7e]/.test(domain)
  )
    throw new RangeError("keywire: domain must be 1 to 64 printable ASCII bytes without spaces");
  return domain;
}
