import { describe, expect, inject, test } from "vitest";
import answers from "../../../../../testdata/vectors/discovery/answers.json";
import infoVectors from "../../../../../testdata/vectors/discovery/info.json";
import vectors from "../../../../../testdata/vectors/discovery/reach.json";
import { isKeywireError } from "../errors.ts";
import {
  type DiscoveredNode,
  MAX_ANSWER,
  nearby,
  normalizeReach,
  REACH_ALPHABET,
  reach,
} from "./index.ts";

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

test("normalizeReach follows the shared vectors", () => {
  expect(REACH_ALPHABET).toBe(vectors.alphabet);
  for (const v of vectors.valid) expect(normalizeReach(v.typed)).toBe(v.code);
  for (const typed of vectors.invalid) expect(normalizeReach(typed)).toBe("");
  expect(normalizeReach("abcd-2345 2")).toBe("");
  expect(normalizeReach("a".repeat(1 << 20))).toBe("");
});

test("the largest answer a Go relay writes is read, within the derived bound", async () => {
  expect(MAX_ANSWER).toBe(answers.maxAnswer);
  expect(new TextEncoder().encode(answers.answer).length).toBeLessThanOrEqual(MAX_ANSWER);
  const got = await nearby("wss://relay.example/", { fetch: answering(200, answers.answer) });
  expect(got).toHaveLength(16);
  expect(got[0]!.name).toBe('"'.repeat(64));
  expect(got[2]!.name).toBe("<".repeat(64));
  expect(got[0]!.info).toEqual(new Uint8Array(64).fill(0xff));
});

const good = {
  network: "ab".repeat(32),
  node: "cd".repeat(16),
  key: "ef".repeat(32),
  name: "Synthetic node",
  networkName: "",
  info: "aW50ZXJvcA",
};

// answering is a fetch that answers every request with status and body,
// recording what was asked.
function answering(status: number, body: string | Uint8Array<ArrayBuffer>, asked: Request[] = []) {
  return (async (url: string | URL | Request, init?: RequestInit) => {
    asked.push(new Request(url, init));
    return new Response(status === 204 ? null : body, { status });
  }) as typeof fetch;
}

describe("answers", () => {
  test("info follows the shared vectors, CR and LF refused", async () => {
    for (const c of infoVectors.valid) {
      const n = await reach("wss://relay.example/", "23456789", {
        fetch: answering(200, JSON.stringify({ ...good, info: c.info })),
      });
      expect(n && hex(n.info), c.info).toBe(c.hex);
    }
    for (const info of infoVectors.invalid) {
      await expect(
        reach("wss://relay.example/", "23456789", {
          fetch: answering(200, JSON.stringify({ ...good, info })),
        }),
        JSON.stringify(info),
      ).rejects.toThrow();
    }
  });

  test("a well-formed answer is read", async () => {
    const asked: Request[] = [];
    const got = await nearby("wss://relay.example:8443/some/path", {
      fetch: answering(200, JSON.stringify([good]), asked),
    });
    expect(asked[0]!.url).toBe("https://relay.example:8443/nearby");
    expect(asked[0]!.method).toBe("GET");
    expect(got).toHaveLength(1);
    const n = got[0] as DiscoveredNode;
    expect(hex(n.network)).toBe(good.network);
    expect(hex(n.node)).toBe(good.node);
    expect(hex(n.key)).toBe(good.key);
    expect(n.name).toBe(good.name);
    expect(new TextDecoder().decode(n.info)).toBe("interop");
    const empty = await nearby("ws://127.0.0.1:1/", { fetch: answering(200, "[]", asked) });
    expect(empty).toEqual([]);
    expect(asked[1]!.url).toBe("http://127.0.0.1:1/nearby");
  });

  test("reach sends the normalised code only, and reads 404 as none", async () => {
    const asked: Request[] = [];
    expect(
      await reach("wss://relay.example/", "not a code", { fetch: answering(200, "{}", asked) }),
    ).toBe(undefined);
    expect(asked).toHaveLength(0);
    expect(
      await reach("wss://relay.example/", "abcd-2345", {
        fetch: answering(404, "not found", asked),
      }),
    ).toBe(undefined);
    expect(asked[0]!.method).toBe("POST");
    expect(asked[0]!.url).toBe("https://relay.example/reach");
    expect(await asked[0]!.text()).toBe('{"code":"ABCD2345"}');
    const found = await reach("wss://relay.example/", "ABCD2345", {
      fetch: answering(200, JSON.stringify(good)),
    });
    expect(found?.name).toBe(good.name);
  });

  test("busy and other statuses", async () => {
    for (const status of [429, 503]) {
      const err = await nearby("wss://relay.example/", { fetch: answering(status, "busy") }).catch(
        (e) => e,
      );
      expect(isKeywireError(err, "busy")).toBe(true);
    }
    for (const status of [400, 500, 204]) {
      await expect(
        nearby("wss://relay.example/", { fetch: answering(status, "x") }),
      ).rejects.toThrow();
    }
    await expect(nearby("wss://relay.example/", { fetch: answering(404, "x") })).rejects.toThrow();
  });

  test("answers past each bound are refused", async () => {
    const bad: Record<string, unknown> = {
      "17 Nodes": Array(17).fill(good),
      "an object": good,
      "an extra key": [{ ...good, extra: 1 }],
      "a missing key": [{ ...good, info: undefined }],
      "upper-case hex": [{ ...good, key: "EF".repeat(32) }],
      "a short id": [{ ...good, node: "cd".repeat(15) }],
      "a long key": [{ ...good, key: "ef".repeat(33) }],
      "a numeric name": [{ ...good, name: 7 }],
      "a bad name": [{ ...good, name: " padded" }],
      "a bad network name": [{ ...good, networkName: "a\u0000b" }],
      "65 bytes of info": [{ ...good, info: "A".repeat(87) }],
      "padded info": [{ ...good, info: "aW50ZXJvcA==" }],
      "standard base64": [{ ...good, info: "a+/=" }],
      "non-canonical info": [{ ...good, info: "aR" }],
      "info of one character": [{ ...good, info: "a" }],
    };
    for (const [name, answer] of Object.entries(bad)) {
      await expect(
        nearby("wss://relay.example/", { fetch: answering(200, JSON.stringify(answer)) }),
        name,
      ).rejects.toThrow();
    }
    const huge = JSON.stringify([{ ...good, name: "x".repeat(MAX_ANSWER) }]);
    await expect(nearby("wss://relay.example/", { fetch: answering(200, huge) })).rejects.toThrow(
      /too large/,
    );
    await expect(
      nearby("wss://relay.example/", { fetch: answering(200, "{not json") }),
    ).rejects.toThrow();
    await expect(
      nearby("wss://relay.example/", { fetch: answering(200, new Uint8Array([0x5b, 0xff, 0x5d])) }),
    ).rejects.toThrow();
    // A full answer at the bounds is taken.
    const full = Array(16).fill({
      ...good,
      info: `${"_".repeat(85)}w`,
      networkName: "N".repeat(64),
    });
    expect(
      await nearby("wss://relay.example/", { fetch: answering(200, JSON.stringify(full)) }),
    ).toHaveLength(16);
  });

  test("relay URLs keywire does not take are refused", async () => {
    for (const url of [
      "https://relay.example/",
      "wss://Relay.example/",
      "relay.example",
      "wss://relay.example/?x",
    ]) {
      await expect(nearby(url, { fetch: answering(200, "[]") }), url).rejects.toThrow();
    }
  });
});

// The Go relay serving discovery; browsers are not among the pages it lets
// read its answers, so this runs in Node.
describe.skipIf(typeof document !== "undefined")("interop with the Go relay", () => {
  const echo = inject("echo");
  test("the Go Node is listed nearby and found by its code", async () => {
    const near = await nearby(echo.discoveryURL);
    const listed = near.find((n) => hex(n.key) === echo.key);
    expect(listed).toBeDefined();
    expect(hex(listed!.network)).toBe(echo.network);
    expect(new TextDecoder().decode(listed!.info)).toBe("interop");
    const typed = `${echo.reachCode.slice(0, 4).toLowerCase()}-${echo.reachCode.slice(4)}`;
    const found = await reach(echo.discoveryURL, typed);
    expect(found && hex(found.key)).toBe(echo.key);
    expect(found?.name).toBe(listed!.name);
    expect(
      await reach(echo.discoveryURL, echo.reachCode === "22222222" ? "33333333" : "22222222"),
    ).toBe(undefined);
  });
});

// The TypeScript relay serving discovery, to which a Go Node published its
// listing with the Go Publisher, its Network's name proof among it; the Go
// client looked it up there, and so does this one. In Node, as above.
describe.skipIf(typeof document !== "undefined")("interop with the TypeScript relay", () => {
  const echo = inject("echo");
  test("the Go client finds the Go Node's listing at the TypeScript relay", () => {
    expect(echo.listedReach).toBe(echo.listedKey);
    expect(echo.listedNearby.split(",")).toContain(`${echo.listedKey}/Interop home/listed`);
  });

  test("the TypeScript client finds it too, its Network's name verified", async () => {
    const near = await nearby(echo.tsRelayURL);
    const listed = near.find((n) => hex(n.key) === echo.listedKey);
    expect(listed).toBeDefined();
    expect(hex(listed!.network)).toBe(echo.listedNetwork);
    expect(listed!.name).toBe("Interop listing");
    expect(listed!.networkName).toBe("Interop home");
    expect(new TextDecoder().decode(listed!.info)).toBe("listed");
    const found = await reach(echo.tsRelayURL, echo.listedCode.toLowerCase());
    expect(found && hex(found.key)).toBe(echo.listedKey);
    expect(
      await reach(echo.tsRelayURL, echo.listedCode === "22222222" ? "33333333" : "22222222"),
    ).toBe(undefined);
  });
});
