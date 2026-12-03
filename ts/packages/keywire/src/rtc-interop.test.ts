import { expect, inject, test } from "vitest";
import { dial, openServiceStream } from "./conn.ts";
import { importKeypair } from "./index.ts";
import { CODE_CANCEL } from "./mux/frame.ts";
import { fromHex } from "./noise/testutil.ts";
import { dialRtc } from "./rtc.ts";

const echo = inject("echo");

test("upgrades an authenticated connection to WebRTC and echoes a mux stream", async () => {
  expect(typeof RTCPeerConnection).toBe("function");
  const options = {
    app: "interop",
    network: fromHex(echo.network),
    keypair: await importKeypair(fromHex(echo.clientPkcs8), fromHex(echo.clientPublic)),
    remote: fromHex(echo.key),
    credentials: echo.clientCredentials.split(",").map(fromHex),
  };
  const carrier = await dial(echo.url, options);
  expect(carrier.isWebRTC).toBe(false);
  try {
    const rtc = await dialRtc(carrier, options);
    try {
      expect(rtc.isWebRTC).toBe(true);
      carrier.close();
      const stream = rtc.openStream();
      const message = Uint8Array.from({ length: 200_000 }, (_, i) => i % 251);
      const sending = stream.write(message).then(() => stream.closeWrite());
      const received = new Uint8Array(message.length);
      let offset = 0;
      for (let part = await stream.read(); part; part = await stream.read()) {
        expect(offset + part.length).toBeLessThanOrEqual(received.length);
        received.set(part, offset);
        offset += part.length;
      }
      await sending;
      expect(offset).toBe(message.length);
      expect(received).toEqual(message);
    } finally {
      rtc.close();
    }
  } finally {
    carrier.close();
  }
}, 30_000);

test("refuses a second WebRTC offer on the same connection", async () => {
  const carrier = await dial(echo.url, {
    app: "interop",
    network: fromHex(echo.network),
    keypair: await importKeypair(fromHex(echo.clientPkcs8), fromHex(echo.clientPublic)),
    remote: fromHex(echo.key),
    credentials: echo.clientCredentials.split(",").map(fromHex),
  });
  const first = openServiceStream(carrier, 7);
  let ended = false;
  const firstRead = first.read().then(
    () => {
      ended = true;
    },
    () => {
      ended = true;
    },
  );
  try {
    // The first offer is deliberately incomplete, holding the service slot.
    await first.write(Uint8Array.of(0));
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(ended).toBe(false);
    const second = openServiceStream(carrier, 7);
    await expect(second.read()).rejects.toMatchObject({ code: CODE_CANCEL, remote: true });
    expect(ended).toBe(false);
  } finally {
    first.reset(CODE_CANCEL);
    carrier.close();
    await firstRead;
  }
}, 10_000);
