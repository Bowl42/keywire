import { playwright } from "@vitest/browser-playwright";
import { defineConfig } from "vitest/config";
import { firefoxLaunchOptions } from "../../vitest.firefox.ts";

const RTC_INTEROP = "src/rtc-interop.test.ts";

export default defineConfig({
  test: {
    globalSetup: ["./test/echo-peer.ts"],
    // Throughput runs only on demand: `pnpm perf`.
    exclude: process.env.PERF ? [] : ["**/*.perf.test.ts"],
    projects: [
      // gc lets the perf tests measure memory per stream.
      {
        extends: true,
        test: {
          name: "node",
          exclude: [...(process.env.PERF ? [] : ["**/*.perf.test.ts"]), RTC_INTEROP],
          execArgv: process.env.PERF ? ["--expose-gc"] : [],
        },
      },
      // Node has no WebRTC of its own: only the WebRTC interop tests get one.
      {
        extends: true,
        test: {
          name: "node-webrtc",
          include: [RTC_INTEROP],
          setupFiles: ["./test/node-webrtc.ts"],
        },
      },
      {
        extends: true,
        test: {
          name: "browser",
          browser: {
            enabled: true,
            headless: true,
            provider: playwright(),
            instances: [
              { browser: "chromium" },
              { browser: "webkit" },
              {
                browser: "firefox",
                provider: playwright({ launchOptions: firefoxLaunchOptions() }),
              },
            ],
          },
        },
      },
    ],
  },
});
