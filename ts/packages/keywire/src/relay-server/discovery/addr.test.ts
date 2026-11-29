// Client addresses, options and same-network rules, as Go's discovery
// address tests check them.
import { expect, test } from "vitest";
import { canonicalAddr, parseAddr, parsePrefix, type SameNetwork, sameNetwork } from "./addr.ts";
import { DiscoveryService } from "./service.ts";

const request = (remoteAddress: string, ...values: string[]) => ({
  remoteAddress,
  headers: new Headers(values.map((v) => ["X-Client-IP", v] as [string, string])),
});

test("client addresses are resolved directly, or from a trusted proxy's one header", () => {
  const direct = new DiscoveryService();
  const proxied = new DiscoveryService({
    clientIPHeader: "X-Client-IP",
    trustedProxies: ["10.0.0.0/8", "::ffff:192.0.2.9/128"],
  });
  const cases: [string, DiscoveryService, ReturnType<typeof request>, string | undefined][] = [
    ["direct", direct, request("198.51.100.4"), "198.51.100.4"],
    ["direct ignores the header", direct, request("198.51.100.4", "203.0.113.1"), "198.51.100.4"],
    ["mapped", direct, request("::ffff:198.51.100.4"), "198.51.100.4"],
    ["zone", direct, request("fe80::1%en0"), "fe80::1"],
    ["ipv6", direct, request("2001:DB8:0:0:0:0:0:1"), "2001:db8::1"],
    ["a port", direct, request("198.51.100.4:5000"), undefined],
    ["none", direct, request(""), undefined],
    ["trusted proxy", proxied, request("10.1.2.3", "203.0.113.1"), "203.0.113.1"],
    ["trusted proxy, padded", proxied, request("10.1.2.3", " 203.0.113.1\t"), "203.0.113.1"],
    ["trusted proxy, mapped prefix", proxied, request("192.0.2.9", "2001:db8::1"), "2001:db8::1"],
    [
      "trusted proxy, mapped header",
      proxied,
      request("10.1.2.3", "::ffff:203.0.113.1"),
      "203.0.113.1",
    ],
    ["untrusted peer", proxied, request("198.51.100.4", "203.0.113.1"), "198.51.100.4"],
    ["missing", proxied, request("10.1.2.3"), undefined],
    ["repeated", proxied, request("10.1.2.3", "203.0.113.1", "203.0.113.1"), undefined],
    ["list", proxied, request("10.1.2.3", "203.0.113.1, 203.0.113.2"), undefined],
    ["comma", proxied, request("10.1.2.3", "203.0.113.1,"), undefined],
    ["port", proxied, request("10.1.2.3", "203.0.113.1:80"), undefined],
    ["bracketed", proxied, request("10.1.2.3", "[2001:db8::1]"), undefined],
    ["zoned", proxied, request("10.1.2.3", "fe80::1%en0"), undefined],
    ["name", proxied, request("10.1.2.3", "relay.example"), undefined],
    ["empty", proxied, request("10.1.2.3", ""), undefined],
  ];
  for (const [why, d, req, want] of cases) expect(d.clientAddr(req), why).toBe(want);
});

test("addresses are read in netip's grammar and written in one text", () => {
  const texts: [string, string][] = [
    ["0.0.0.0", "0.0.0.0"],
    ["255.255.255.255", "255.255.255.255"],
    ["::", "::"],
    ["::1", "::1"],
    ["1::", "1::"],
    ["1:2:3:4:5:6:7::", "1:2:3:4:5:6:7:0"],
    ["1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:102:304"],
    ["::1.2.3.4", "::102:304"],
    ["::ffff:1.2.3.4", "1.2.3.4"],
    ["::FFFF:102:304", "1.2.3.4"],
    ["2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"],
    ["2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"],
    ["fe80::1%eth0", "fe80::1"],
  ];
  for (const [s, want] of texts) expect(canonicalAddr(s), s).toBe(want);
  for (const s of [
    "",
    "1.2.3",
    "1.2.3.4.5",
    "01.2.3.4",
    "256.1.1.1",
    "1.2.3.4%x",
    ":",
    ":::",
    "1:",
    ":1",
    "1::2::3",
    "1:2:3:4:5:6:7:8:9",
    "1:2:3:4:5:6:7:8::",
    "::1%",
    "12345::",
    "g::",
    "1.2.3.4:80",
    "[::1]",
    " 1.2.3.4",
    "1:2:3:4:5:6:7:1.2.3.4",
  ])
    expect(parseAddr(s), JSON.stringify(s)).toBeUndefined();
  expect(parsePrefix("10.0.0.0/8")?.bits).toBe(8);
  expect(parsePrefix("::ffff:10.0.0.0/104")?.bits).toBe(8);
  expect(parsePrefix("192.0.2.1")?.bits).toBe(32);
  for (const s of [
    "10.0.0.0/33",
    "10.0.0.0/08",
    "::ffff:0:0/95",
    "fe80::/10%x",
    "fe80::1%x",
    "x/8",
    "10.0.0.0/",
  ])
    expect(parsePrefix(s), s).toBeUndefined();
});

test("every option is checked when the service is made", () => {
  const long = `https://${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.example`;
  expect(long.length).toBeGreaterThan(200);
  const refused: Record<string, ConstructorParameters<typeof DiscoveryService>[0]> = {
    wildcard: { origins: ["*"] },
    null: { origins: ["null"] },
    path: { origins: ["https://app.example/"] },
    query: { origins: ["https://app.example?x"] },
    "user info": { origins: ["https://user@app.example"] },
    fragment: { origins: ["https://app.example#x"] },
    ws: { origins: ["wss://app.example"] },
    "upper case": { origins: ["HTTPS://APP.EXAMPLE"] },
    "too long": { origins: [long] },
    twice: { origins: ["https://app.example", "https://app.example"] },
    "17 origins": { origins: Array.from({ length: 17 }, (_, i) => `https://a${i}.example`) },
    "header alone": { clientIPHeader: "X-Client-IP" },
    "proxies alone": { trustedProxies: ["10.0.0.0/8"] },
    "bad header": { clientIPHeader: "X Client", trustedProxies: ["10.0.0.0/8"] },
    "invalid prefix": { clientIPHeader: "X-Client-IP", trustedProxies: ["10.0.0.0/33"] },
    "65 proxies": {
      clientIPHeader: "X-Client-IP",
      trustedProxies: Array.from({ length: 65 }, () => "10.0.0.1"),
    },
    "unknown same network": { sameNetwork: "subnet" as SameNetwork },
    "requests -1": { limits: { requests: -1 } },
    "requests 4097": { limits: { requests: 4097 } },
    "reach 1001": { limits: { reachPerMinute: 1001 } },
    "nearby -1": { limits: { nearbyPerMinute: -1 } },
    "addresses 2^20+1": { limits: { addresses: (1 << 20) + 1 } },
    "listings 601": { limits: { listingsPerMinute: 601 } },
    "listed sessions 0.5": { limits: { listedSessions: 0.5 } },
    "listed sessions 2^20+1": { limits: { listedSessions: (1 << 20) + 1 } },
    "lookup calls -1": { limits: { lookupCalls: -1 } },
    "lookup calls 4097": { limits: { lookupCalls: 4097 } },
    "body 1 ms": { limits: { bodyTimeoutMs: 1 } },
    "write 2 min": { limits: { writeTimeoutMs: 120_000 } },
    "listing -1": { limits: { listingTimeoutMs: -1 } },
    "listing 1.5 s": { limits: { listingTimeoutMs: 1500.5 } },
  };
  for (const [why, opts] of Object.entries(refused))
    expect(() => new DiscoveryService(opts), why).toThrow();
  const d = new DiscoveryService({
    origins: [
      "https://app.example",
      "http://localhost:8080",
      "https://[2001:db8::1]:8443",
      "http://192.0.2.1",
    ],
    limits: { requests: 3 },
  });
  expect(d.limits.requests).toBe(3);
  expect(new DiscoveryService().limits).toEqual({
    requests: 64,
    reachPerMinute: 10,
    nearbyPerMinute: 30,
    addresses: 4096,
    listingsPerMinute: 6,
    listedSessions: 1024,
    lookupCalls: 64,
    bodyTimeoutMs: 5000,
    writeTimeoutMs: 5000,
    listingTimeoutMs: 5000,
  });
});

test("each same-network rule matches as it says, an unknown address matching nothing", () => {
  const cases: [SameNetwork, string, string, boolean][] = [
    ["address", "203.0.113.1", "203.0.113.1", true],
    ["address", "203.0.113.1", "203.0.113.2", false],
    ["address", "10.1.2.3", "192.168.50.7", false],
    ["address", "10.1.2.3", "10.1.2.4", false],
    ["address", "::1", "127.0.0.1", false],
    ["address", "2001:db8::1", "2001:db8::2", false],
    ["address-or-ipv6-64", "2001:db8::1", "2001:db8::2", true],
    ["address-or-ipv6-64", "2001:db8::1", "2001:db8:0:1::1", false],
    ["address-or-ipv6-64", "10.1.2.3", "10.1.2.4", false],
    ["address-or-ipv6-64", "203.0.113.1", "203.0.113.1", true],
    ["private", "10.1.2.3", "192.168.50.7", true],
    ["private", "172.16.0.1", "172.31.255.1", true],
    ["private", "172.32.0.1", "10.0.0.1", false],
    ["private", "::1", "fe80::1", true],
    ["private", "fd00::1", "169.254.0.1", true],
    ["private", "10.1.2.3", "203.0.113.1", false],
    ["private", "203.0.113.1", "203.0.113.2", false],
  ];
  for (const [rule, x, y, want] of cases)
    expect(sameNetwork(rule, x, y), `${rule} ${x} ${y}`).toBe(want);
  for (const rule of ["address", "address-or-ipv6-64", "private"] as const) {
    expect(sameNetwork(rule, "", "")).toBe(false);
    expect(sameNetwork(rule, "", "10.0.0.1")).toBe(false);
  }
});

// huge is an array of length n whose elements may not be read.
function huge(n: number) {
  const read: PropertyKey[] = [];
  const list = new Proxy(new Array<string>(n), {
    get(target, key, receiver) {
      if (typeof key === "string" && /^\d+$/.test(key)) read.push(key);
      if (key === Symbol.iterator) read.push(key);
      return Reflect.get(target, key, receiver);
    },
  });
  return { list, read };
}

test("an oversized list option is refused by its length, none of it read", () => {
  for (const [why, make] of [
    ["origins", (l: string[]) => ({ origins: l })],
    ["trusted proxies", (l: string[]) => ({ clientIPHeader: "X-Client-IP", trustedProxies: l })],
  ] as const) {
    const { list, read } = huge(1_000_000);
    expect(() => new DiscoveryService(make(list)), why).toThrow(/at most/);
    expect(read, why).toEqual([]);
  }
});
