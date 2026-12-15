#!/usr/bin/env node
// Builds the Web client into dist/web.  esbuild is the only build dependency;
// output is a single ES module plus static assets.

import { build } from "esbuild";
import * as fs from "node:fs";
import * as path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const outDir = path.join(root, "dist", "web");
fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(outDir, { recursive: true });

await build({
  entryPoints: [path.join(root, "apps", "web-app", "app.ts")],
  outfile: path.join(outDir, "app.js"),
  bundle: true,
  format: "esm",
  target: ["chrome120", "edge120", "firefox121"],
  minify: false,
  sourcemap: false,
  legalComments: "none",
  logLevel: "warning",
});

for (const file of ["index.html", "styles.css", "sw.js"]) {
  fs.copyFileSync(path.join(root, "apps", "web-app", file), path.join(outDir, file));
}

/* The worker is cache-first for the shell. If its bytes never change, the
   browser keeps the old worker (and old cached app.js/styles.css) after a
   deploy. Derive the cache name from the actual shell bytes so every changed
   build installs a fresh worker and the activate handler drops the old cache. */
const { createHash } = await import("node:crypto");
const shellHash = createHash("sha256");
for (const file of ["index.html", "styles.css", "app.js"]) {
  shellHash.update(fs.readFileSync(path.join(outDir, file)));
}
const cacheName = `sv-shell-${shellHash.digest("hex").slice(0, 12)}`;
const swPath = path.join(outDir, "sw.js");
const swSource = fs.readFileSync(swPath, "utf8");
const swBuilt = swSource.replace(/const SHELL_CACHE = "[^"]+";/, `const SHELL_CACHE = "${cacheName}";`);
if (swBuilt === swSource) throw new Error("build-web: SHELL_CACHE declaration not found in sw.js");
fs.writeFileSync(swPath, swBuilt);

const size = fs.statSync(path.join(outDir, "app.js")).size;
console.log(
  `web build written to ${path.relative(root, outDir)} (app.js ${(size / 1024).toFixed(1)} KiB, ${cacheName})`,
);
