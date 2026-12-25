import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { runInNewContext as execInVmCtx } from "node:vm";
import { describe, expect, it } from "vitest";

import { dispatchWireFrame, resolveOutTarget } from "../transport/outRouter";
import { arrLen } from "../utils/platform";
import { buildPrecacheUrls, CORE_PRECACHE_URLS } from "../utils/precacheManifest";

interface SwInstallHarness {
  addedUrls: string[];
  skipCalled: boolean;
  runInstall: () => Promise<void>;
}

function createSwHarness(
  fetchImpl: (url: string) => Promise<{ ok: boolean; json: () => Promise<unknown> }>,
): SwInstallHarness {
  const listeners = new Map<string, (evt: { waitUntil: (p: Promise<unknown>) => void }) => void>();
  const harness: SwInstallHarness = {
    addedUrls: [],
    skipCalled: false,
    runInstall: async (): Promise<void> => {
      const handler = listeners.get("install");
      if (handler === undefined) {
        throw new Error("sw.js did not register install listener");
      }
      const pending: Promise<unknown>[] = [];
      handler({
        waitUntil: (p: Promise<unknown>): void => {
          pending.push(p);
        },
      });
      await Promise.all(pending);
    },
  };

  const sandboxSelf: Record<string, unknown> = {
    location: { origin: "https://5angxr.github.io" },
    ["addEventListener"]: (
      name: string,
      fn: (evt: { waitUntil: (p: Promise<unknown>) => void }) => void,
    ): void => {
      listeners.set(name, fn);
    },
    skipWaiting: (): void => {
      harness.skipCalled = true;
    },
    clients: {
      claim: (): Promise<void> => Promise.resolve(),
    },
  };

  const sandboxCaches = {
    open: async (): Promise<{ addAll: (urls: readonly string[]) => Promise<void> }> => ({
      addAll: async (urls: readonly string[]): Promise<void> => {
        harness.addedUrls = [...urls];
      },
    }),
    keys: async (): Promise<string[]> => [],
    delete: async (): Promise<boolean> => true,
    match: async (): Promise<undefined> => undefined,
  };

  const swCode = readFileSync(resolve(__dirname, "../../public/sw.js"), "utf8");
  execInVmCtx(swCode, {
    self: sandboxSelf,
    caches: sandboxCaches,
    fetch: fetchImpl,
    URL,
  });
  return harness;
}

describe("outbound single-target transport router", () => {
  it("dispatches exactly once in auto mode when all transports are ready", () => {
    const sample = new Uint8Array([0xf0, 0x7e, 0x7f, 0x06, 0x01, 0xf7]);
    let webMidiHits = 0;
    let bleHits = 0;
    let bridgeHits = 0;
    const target = dispatchWireFrame(
      "auto",
      {
        webmidiReady: (): boolean => true,
        bleReady: (): boolean => true,
        bridgeReady: (): boolean => true,
        sendWebMidi: (): void => {
          webMidiHits += 1;
        },
        sendBle: (): void => {
          bleHits += 1;
        },
        sendBridge: (): void => {
          bridgeHits += 1;
        },
      },
      sample,
    );
    expect(target).toBe("webmidi");
    expect(webMidiHits).toBe(1);
    expect(bleHits).toBe(0);
    expect(bridgeHits).toBe(0);
    expect(webMidiHits + bleHits + bridgeHits).toBe(1);
  });

  it("falls back deterministically and honors explicit target locks", () => {
    expect(
      resolveOutTarget("auto", { webmidiReady: false, bleReady: true, bridgeReady: true }),
    ).toBe("ble");
    expect(
      resolveOutTarget("auto", { webmidiReady: false, bleReady: false, bridgeReady: true }),
    ).toBe("bridge");
    expect(
      resolveOutTarget("auto", { webmidiReady: false, bleReady: false, bridgeReady: false }),
    ).toBe("none");

    expect(
      resolveOutTarget("bridge", { webmidiReady: true, bleReady: true, bridgeReady: true }),
    ).toBe("bridge");
    expect(
      resolveOutTarget("ble", { webmidiReady: true, bleReady: false, bridgeReady: true }),
    ).toBe("none");
    expect(
      resolveOutTarget("webmidi", { webmidiReady: false, bleReady: true, bridgeReady: true }),
    ).toBe("none");

    const sample = new Uint8Array([0xb0, 0x07, 0x7f]);
    let bridgeHits = 0;
    let webMidiHits = 0;
    const lockedTarget = dispatchWireFrame(
      "bridge",
      {
        webmidiReady: (): boolean => true,
        bleReady: (): boolean => true,
        bridgeReady: (): boolean => true,
        sendWebMidi: (): void => {
          webMidiHits += 1;
        },
        sendBle: (): void => {
          webMidiHits += 1;
        },
        sendBridge: (): void => {
          bridgeHits += 1;
        },
      },
      sample,
    );
    expect(lockedTarget).toBe("bridge");
    expect(bridgeHits).toBe(1);
    expect(webMidiHits).toBe(0);
  });
});

describe("PWA cold-offline precache manifest and service worker", () => {
  it("merges hashed assets while excluding source maps and manifest itself", () => {
    const urls = buildPrecacheUrls([
      "assets/index-Bgx7kSJn.js",
      "assets/index-B91C6f0r.css",
      "assets/index-Bgx7kSJn.js.map",
      "precache-manifest.json",
      ".\\assets\\extra-chunk.js",
      "",
    ]);
    for (const core of CORE_PRECACHE_URLS) {
      expect(urls).toContain(core);
    }
    expect(urls).toContain("./assets/index-Bgx7kSJn.js");
    expect(urls).toContain("./assets/index-B91C6f0r.css");
    expect(urls).toContain("./assets/extra-chunk.js");
    expect(urls.some((u) => u.endsWith(".map"))).toBe(false);
    expect(urls).not.toContain("./precache-manifest.json");
  });

  it("precaches manifest URLs during sw.js install and falls back offline", async () => {
    const okHarness = createSwHarness(async (url) => {
      expect(url).toBe("./precache-manifest.json");
      return {
        ok: true,
        json: async (): Promise<unknown> => ({
          urls: [
            "./",
            "./index.html",
            "./adapter_wasm.wasm",
            "./assets/index-hash123.js",
            "./assets/index-hash123.css",
          ],
        }),
      };
    });
    await okHarness.runInstall();
    expect(okHarness.skipCalled).toBe(true);
    expect(okHarness.addedUrls).toContain("./assets/index-hash123.js");
    expect(okHarness.addedUrls).toContain("./assets/index-hash123.css");
    expect(okHarness.addedUrls).toContain("./adapter_wasm.wasm");

    const fallbackHarness = createSwHarness(async () => {
      throw new Error("manifest unreachable");
    });
    await fallbackHarness.runInstall();
    expect(fallbackHarness.skipCalled).toBe(true);
    expect(arrLen(fallbackHarness.addedUrls)).toBe(arrLen(CORE_PRECACHE_URLS));
    expect(fallbackHarness.addedUrls).toContain("./index.html");
  });
});
