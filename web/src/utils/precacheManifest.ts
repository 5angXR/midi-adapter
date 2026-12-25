export const CORE_PRECACHE_URLS: readonly string[] = [
  "./",
  "./index.html",
  "./adapter_wasm.wasm",
  "./manifest.webmanifest",
  "./icon.svg",
];

export function buildPrecacheUrls(bundleFiles: readonly string[]): string[] {
  const seen = new Set<string>(CORE_PRECACHE_URLS);
  for (const rel of bundleFiles) {
    const clean = rel.replace(/\\/g, "/").replace(/^\.\//, "");
    if (clean === "" || clean.endsWith(".map") || clean === "precache-manifest.json") {
      continue;
    }
    seen.add(`./${clean}`);
  }
  return Array.from(seen).sort();
}
