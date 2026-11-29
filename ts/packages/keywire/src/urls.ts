// The one grammar every keywire implementation takes for the URLs devices
// exchange: endpoints and relays (ws, wss).
// Go: internal/urls, which spells the grammar out.

export const MAX_ENDPOINT = 128;
// MAX_ORIGIN bounds a web page's origin, in bytes.
export const MAX_ORIGIN = 200;

// validEndpoint reports whether s is a ws or wss URL in the grammar.
export function validEndpoint(s: string): boolean {
  return s.length <= MAX_ENDPOINT && valid(s, "ws", "wss");
}

// validPage reports whether s is an http(s) URL in the shared grammar.
export function validPage(s: string): boolean {
  return s.length <= MAX_ENDPOINT && valid(s, "http", "https");
}

// checkUrl throws unless url is one keywire dials: a valid endpoint. It
// names the URL only when it is short enough to be one, so that the error
// stays bounded.
export function checkUrl(url: string): void {
  if (validEndpoint(url)) return;
  if (url.length > MAX_ENDPOINT)
    throw new Error(
      `keywire: a URL of ${url.length} characters is longer than the ${MAX_ENDPOINT} keywire takes`,
    );
  throw new Error(`keywire: ${JSON.stringify(url)} is not a ws or wss URL keywire takes`);
}

// validOrigin reports whether s is a web page's origin in the grammar: http
// or https, a host and an optional port, and no path.
export function validOrigin(s: string): boolean {
  const rest = s.slice(s.indexOf("://") + 3);
  return s.length <= MAX_ORIGIN && !rest.includes("/") && valid(s, "http", "https");
}

function valid(s: string, ...schemes: [string, string]): boolean {
  const i = s.indexOf("://");
  if (i < 0 || !schemes.includes(s.slice(0, i))) return false;
  const rest = s.slice(i + 3);
  const slash = rest.indexOf("/");
  const authority = slash < 0 ? rest : rest.slice(0, slash);
  if (slash >= 0 && !/^[A-Za-z0-9\-._~/]*$/.test(rest.slice(slash + 1))) return false;
  let port = "";
  if (authority.startsWith("[")) {
    const end = authority.indexOf("]");
    if (end < 0 || !validIPv6(authority.slice(1, end))) return false;
    port = authority.slice(end + 1);
  } else {
    const colon = authority.indexOf(":");
    const host = colon < 0 ? authority : authority.slice(0, colon);
    if (colon >= 0) port = authority.slice(colon);
    if (!validName(host)) return false;
  }
  return port === "" || validPort(port);
}

function validName(host: string): boolean {
  if (host === "" || host.length > 253) return false;
  const labels = host.split(".");
  if (!labels.every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) return false;
  if (!/^[0-9]+$/.test(labels.at(-1)!)) return true;
  // A name ending in digits is an IPv4 address, in its one spelling.
  return (
    labels.length === 4 && labels.every((l) => /^(0|[1-9][0-9]{0,2})$/.test(l) && Number(l) <= 255)
  );
}

function validPort(s: string): boolean {
  return /^:[1-9][0-9]{0,4}$/.test(s) && Number(s.slice(1)) <= 65535;
}

// validIPv6 reports whether s is an IPv6 address in RFC 5952's canonical
// text: lowercase, no leading zeros, the longest run of two or more zero
// groups (the first of equal runs) shortened to "::". No zone, and no
// IPv4-mapped or dotted form.
function validIPv6(s: string): boolean {
  if (!/^[0-9a-f:]+$/.test(s)) return false;
  const halves = s.split("::");
  if (halves.length > 2) return false;
  const part = (h: string) => (h === "" ? [] : h.split(":"));
  const head = part(halves[0]!);
  const tail = halves.length === 2 ? part(halves[1]!) : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return false;
  const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill("0"), ...tail];
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return false;
  const values = groups.map((g) => parseInt(g, 16));
  // IPv4-mapped addresses (::ffff:a.b.c.d) are refused.
  if (values.slice(0, 5).every((v) => v === 0) && values[5] === 0xffff) return false;
  return canonicalIPv6(values) === s;
}

// canonicalIPv6 writes eight 16-bit groups in RFC 5952's canonical text.
export function canonicalIPv6(values: number[]): string {
  let best = -1;
  let bestLength = 1;
  for (let i = 0; i < 8; ) {
    if (values[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && values[j] === 0) j++;
    if (j - i > bestLength) [best, bestLength] = [i, j - i];
    i = j;
  }
  const hex = values.map((v) => v.toString(16));
  if (best < 0) return hex.join(":");
  return `${hex.slice(0, best).join(":")}::${hex.slice(best + bestLength).join(":")}`;
}
