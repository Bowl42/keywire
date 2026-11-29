// Prints throughput against the Go Node; run with `pnpm perf`.
import { expect, inject, test } from "vitest";
import { dial } from "./conn.ts";
import { importKeypair } from "./index.ts";
import { fromHex } from "./noise/testutil.ts";
import { INTEROP_APP } from "./test-interop.ts";

const echo = inject("echo");

test("throughput", { timeout: 60_000 }, async () => {
  const conn = await dial(echo.url, {
    app: INTEROP_APP,
    network: fromHex(echo.network),
    keypair: await importKeypair(fromHex(echo.clientPkcs8), fromHex(echo.clientPublic)),
    remote: fromHex(echo.key),
  });
  const st = conn.openStream();
  const total = 64 << 20;
  const chunk = new Uint8Array(256 << 10);
  let t = performance.now();
  const writer = (async () => {
    for (let n = 0; n < total; n += chunk.length) await st.write(chunk);
    await st.closeWrite();
  })();
  let got = 0;
  for (let c = await st.read(); c; c = await st.read()) got += c.length;
  await writer;
  const bulk = (2 * total) / 2 ** 20 / ((performance.now() - t) / 1000);

  const st2 = conn.openStream();
  const small = new Uint8Array(100);
  const count = 50_000;
  t = performance.now();
  const writer2 = (async () => {
    // Await every thousandth write: the rest share its wait, and the
    // write queue holds no more than a thousand.
    for (let i = 0; i < count; i++) {
      const w = st2.write(small);
      if (i % 1000 === 999) await w;
    }
    await st2.closeWrite();
  })();
  let got2 = 0;
  for (let c = await st2.read(); c; c = await st2.read()) got2 += c.length;
  await writer2;
  const rate = count / ((performance.now() - t) / 1000);
  const st3 = conn.openStream();
  t = performance.now();
  const reader3 = (async () => {
    let n = 0;
    for (let c = await st3.read(); c; c = await st3.read()) n += c.length;
    return n;
  })();
  for (let i = 0; i < count; i++) await st3.write(small);
  await st3.closeWrite();
  const got3 = await reader3;
  const awaited = count / ((performance.now() - t) / 1000);
  const ua = navigator.userAgent;
  const name = /Firefox/.test(ua)
    ? "firefox"
    : /Chrome/.test(ua)
      ? "chromium"
      : /Safari/.test(ua)
        ? "webkit"
        : "node";
  expect(got3).toBe(count * 100);
  console.log(
    `PERF ${name} bulk echo ${bulk.toFixed(0)} MiB/s (both directions), paced small writes ${(rate / 1000).toFixed(0)}k/s, awaited small writes ${(awaited / 1000).toFixed(0)}k/s`,
  );
  conn.close();
  expect(got).toBe(total);
  expect(got2).toBe(count * 100);
});
