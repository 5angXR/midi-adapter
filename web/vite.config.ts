import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import react from "@vitejs/plugin-react";
import type { Plugin as VitePlugin } from "vite";
import { defineConfig as defCfg } from "vite";

import { toJsonStr } from "./src/utils/platform";
import { buildPrecacheUrls } from "./src/utils/precacheManifest";

function pwaPrecachePlugin(): VitePlugin {
  return {
    name: "midi-adapter-precache",
    writeBundle(outOpts, bundle): void {
      const outDir = outOpts.dir ?? resolve(__dirname, "dist");
      const urls = buildPrecacheUrls(Object.keys(bundle));
      writeFileSync(resolve(outDir, "precache-manifest.json"), toJsonStr({ urls }), "utf8");
    },
  };
}

export default defCfg({
  base: "./",
  plugins: [react(), pwaPrecachePlugin()],
  server: {
    host: "127.0.0.1",
    port: 5173,
  },
});
