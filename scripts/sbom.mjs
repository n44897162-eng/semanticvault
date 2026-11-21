#!/usr/bin/env node
// Minimal CycloneDX 1.5 SBOM generated from the locked dependency tree.
// No network access: the lockfile is the source of truth.

import * as fs from "node:fs";
import * as path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const lockPath = path.join(root, "package-lock.json");
if (!fs.existsSync(lockPath)) throw new Error("package-lock.json missing; run npm install first");
const lock = JSON.parse(fs.readFileSync(lockPath, "utf8"));
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));

const components = [];
for (const [name, entry] of Object.entries(lock.packages ?? {})) {
  if (!name || name === "") continue;
  const moduleName = name.replace(/^node_modules\//, "").replaceAll("node_modules/", "");
  if (!entry || entry.version === undefined) continue;
  if (entry.dev === true && process.env.SV_SBOM_INCLUDE_DEV !== "1") continue;
  components.push({
    type: "library",
    "bom-ref": `pkg:npm/${encodeURIComponent(moduleName)}@${entry.version}`,
    name: moduleName,
    version: entry.version,
    purl: `pkg:npm/${encodeURIComponent(moduleName)}@${entry.version}`,
    ...(entry.license ? { licenses: [{ license: { id: entry.license } }] } : {}),
    ...(entry.integrity ? { hashes: [{ alg: "SHA-512", content: entry.integrity.replace(/^sha512-/, "") }] } : {}),
  });
}
components.sort((a, b) => a["bom-ref"].localeCompare(b["bom-ref"]));

const bom = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  version: 1,
  metadata: {
    timestamp: new Date().toISOString(),
    tools: [{ vendor: "semanticvault", name: "scripts/sbom.mjs", version: "1" }],
    component: { type: "application", name: pkg.name, version: pkg.version, purl: `pkg:npm/${pkg.name}@${pkg.version}` },
  },
  components,
};
const outPath = path.join(root, "sbom.cdx.json");
fs.writeFileSync(outPath, `${JSON.stringify(bom, null, 2)}\n`);
process.stdout.write(`SBOM written to ${path.relative(root, outPath)} (${components.length} components)\n`);
