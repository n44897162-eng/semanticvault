#!/usr/bin/env node
// Real-browser end-to-end test for the Web client, driven over Chrome DevTools
// Protocol.  It exercises the actual bundle: pairing, unlocking, metadata sync,
// search, on-demand verified download, OPFS cache reuse while offline, and the
// service-worker shell after reload.

import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { RelayServer } from "../apps/relay-server/http.ts";
import { Vault } from "../core/vault-api/vault.ts";
import { SyncEngine } from "../core/sync-engine/engine.ts";
import { HttpRelayClient } from "../core/sync-engine/relay-client.ts";
import { createEnrollment } from "../core/sync-engine/enroll.ts";
import { completePairing, createPairingInvite } from "../core/crypto/pairing.ts";
import { makeTmpDir } from "../packages/testkit/tmp.ts";
import { Rng } from "../packages/testkit/rng.ts";

const PASSPHRASE = "browser-e2e-passphrase";
const TEST_KDF = { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
const TEST_CHUNKER = { algorithm: "fastcdc", min: 1024, avg: 4096, max: 16384 };
const WEB_ROOT = path.resolve("dist", "web");
const CHROME = process.env.SV_CHROME ?? "google-chrome";

function log(step, detail = "") {
  process.stdout.write(`[e2e] ${step}${detail ? `: ${detail}` : ""}\n`);
}

class Cdp {
  constructor(socket) {
    this.socket = socket;
    this.nextId = 1;
    this.pending = new Map();
    socket.addEventListener("message", (event) => {
      const message = JSON.parse(event.data);
      if (message.id && this.pending.has(message.id)) {
        const { resolve, reject } = this.pending.get(message.id);
        this.pending.delete(message.id);
        if (message.error) reject(new Error(`${message.error.message} (${JSON.stringify(message.error.data ?? "")})`));
        else resolve(message.result);
      }
    });
  }
  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.socket.send(JSON.stringify({ id, method, params }));
      setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          reject(new Error(`CDP timeout for ${method}`));
        }
      }, 30_000);
    });
  }
  async evaluate(expression) {
    const result = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
      userGesture: true,
    });
    if (result.exceptionDetails) {
      const text = result.exceptionDetails.exception?.description ?? result.exceptionDetails.text;
      throw new Error(`page exception: ${text}`);
    }
    return result.result.value;
  }
}

async function waitFor(fn, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    try {
      last = await fn();
      if (last) return last;
    } catch (error) {
      last = error.message;
    }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw new Error(`timeout waiting for ${label} (last: ${String(last)})`);
}

async function main() {
  if (!fs.existsSync(path.join(WEB_ROOT, "app.js"))) throw new Error("build the web bundle first: node scripts/build-web.mjs");
  const dataDir = makeTmpDir("sv-e2e-relay-");
  const relay = new RelayServer({ port: 0, host: "127.0.0.1", dataDir, webRoot: WEB_ROOT, quiet: true });
  await relay.listen();
  const url = relay.url;
  log("relay", url);

  const alice = await Vault.create({ dir: makeTmpDir("sv-e2e-a-"), passphrase: PASSPHRASE, deviceName: "alice", kdf: TEST_KDF, chunker: TEST_CHUNKER });
  const aliceClient = new HttpRelayClient({ baseUrl: url, vaultId: alice.vaultId, deviceId: alice.deviceId, privateKey: alice.device.privateKey });
  await aliceClient.createVault(Buffer.from(alice.device.publicKey).toString("base64url"), "alice");
  const rng = new Rng("browser-e2e");
  const sourceDir = makeTmpDir("sv-e2e-src-");
  const textPayload = new TextEncoder().encode("# Browser test\n\n本地优先 语义 数据。\n");
  const binPayload = rng.bytes(320_000);
  fs.writeFileSync(path.join(sourceDir, "note.md"), textPayload);
  fs.writeFileSync(path.join(sourceDir, "media.bin"), binPayload);
  const note = await alice.importFile(path.join(sourceDir, "note.md"), { path: "docs/note.md", tags: ["greeting"] });
  const media = await alice.importFile(path.join(sourceDir, "media.bin"), { path: "media/clip.bin" });
  const aliceEngine = new SyncEngine(alice, aliceClient);
  log("alice sync", JSON.stringify(await aliceEngine.runOnce()).slice(0, 120));

  const chromeProfile = makeTmpDir("sv-chrome-");
  const chrome = spawn(CHROME, [
    "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
    "--remote-debugging-port=9333", `--user-data-dir=${chromeProfile}`,
    "--no-first-run", "--no-default-browser-check", `${url}/app/`,
  ], { stdio: ["ignore", "ignore", "pipe"] });
  let chromeErr = "";
  chrome.stderr.on("data", (chunk) => { chromeErr += chunk; });

  try {
    const target = await waitFor(async () => {
      const response = await fetch("http://127.0.0.1:9333/json/list");
      if (!response.ok) return null;
      const targets = await response.json();
      return targets.find((entry) => entry.type === "page" && entry.url.startsWith(url)) ?? null;
    }, 30_000, "chrome target").catch((error) => { throw new Error(`${error.message}; chrome stderr: ${chromeErr.slice(-800)}`); });
    const socket = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      socket.addEventListener("open", resolve, { once: true });
      socket.addEventListener("error", reject, { once: true });
    });
    const cdp = new Cdp(socket);
    await cdp.send("Runtime.enable");
    await waitFor(async () => cdp.evaluate("document.readyState === 'complete' && typeof window.SV === 'object'"), 15_000, "app bootstrap");
    log("page loaded", await cdp.evaluate("document.title"));

    const health = await cdp.evaluate("fetch('/health').then((r) => r.status).catch((e) => 'ERR ' + e.message)");
    log("in-page health", String(health));
    const apiProbe = await cdp.evaluate(`fetch('/v1/diagnostics').then((r) => r.status).catch((e) => 'ERR ' + e.message)`);
    log("in-page diagnostics", String(apiProbe));
    const invite = createPairingInvite(alice.keys.masterKey, alice.vaultId, {
      device_id: alice.deviceId,
      public_key: Buffer.from(alice.device.publicKey).toString("base64url"),
    });
    const inviteJson = JSON.stringify(invite.invite);
    const generated = JSON.parse(await cdp.evaluate(`SV.generateRequest(${JSON.stringify(inviteJson)}).then((r) => JSON.stringify(r))`));
    log("paired request", `code=${generated.code}`);
    const grant = completePairing(invite, generated.request, generated.code);
    const enrollment = createEnrollment({
      vaultId: alice.vaultId,
      authorizerDeviceId: alice.deviceId,
      authorizerPrivateKey: alice.device.privateKey,
      deviceId: generated.request.joiner_device_id,
      publicKey: Buffer.from(generated.request.joiner_public_key, "base64url"),
      name: "browser",
    });
    await alice.enrollDevice(generated.request.joiner_device_id, Buffer.from(generated.request.joiner_public_key, "base64url").toString("hex"), "browser");
    await aliceEngine.runOnce();
    const grantJson = JSON.stringify({
      grant,
      enrollment,
      relay_url: url,
      inviter: { device_id: alice.deviceId, public_key: Buffer.from(alice.device.publicKey).toString("base64url"), name: "alice" },
    });
    await cdp.evaluate(`SV.unlock(${JSON.stringify(grantJson)}).then(() => true)`);
    const status = await cdp.evaluate("SV.status()");
    log("unlocked", status);
    if (!status.includes("已解锁")) {
      const noticeText = await cdp.evaluate("document.getElementById('notice').textContent");
      throw new Error(`unlock status unexpected: ${status}; notice: ${noticeText}`);
    }

    const entries = await cdp.evaluate("SV.list()");
    if (entries.length !== 2) throw new Error(`expected 2 entries, got ${entries.length}`);
    if (!entries.some((entry) => entry.path === "docs/note.md")) throw new Error("docs/note.md missing from web view");
    log("listed entries", entries.map((entry) => `${entry.path} (${entry.size}B)`).join(", "));

    // DOM search
    const domCount = await cdp.evaluate(`(() => {
      const input = document.getElementById('search');
      input.value = 'greeting';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      return document.querySelectorAll('#file-list li').length;
    })()`);
    log("search 'greeting' ->", `${domCount} row(s)`);
    if (domCount !== 1) throw new Error(`expected 1 search row, got ${domCount}`);
    await cdp.evaluate(`(() => { const input = document.getElementById('search'); input.value=''; input.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);

    const decode = async (fileId) => Buffer.from(await cdp.evaluate(`SV.download(${JSON.stringify(fileId)}).then((bytes) => { let s=''; for (let i=0;i<bytes.length;i++) s += String.fromCharCode(bytes[i]); return btoa(s); })`), "base64");
    const textBytes = await decode(note.fileId);
    if (!textBytes.equals(Buffer.from(textPayload))) throw new Error("downloaded text content mismatch");
    const binBytes = await decode(media.fileId);
    if (!binBytes.equals(Buffer.from(binPayload))) throw new Error("downloaded binary content mismatch");
    log("verified download", `${textBytes.length}B + ${binBytes.length}B`);

    // Full-text search over content downloaded in this tab (the note body has
    // "数据" which is absent from its path and tags).
    const bodyHits = await cdp.evaluate("SV.search('数据')");
    if (bodyHits.length !== 1 || bodyHits[0].fileId !== note.fileId) throw new Error(`expected one full-text hit, got ${JSON.stringify(bodyHits)}`);
    const domFullText = await cdp.evaluate(`(() => {
      const input = document.getElementById('search');
      input.value = '数据';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      const rows = document.querySelectorAll('#file-list li').length;
      input.value = ''; input.dispatchEvent(new Event('input', { bubbles: true }));
      return rows;
    })()`);
    if (domFullText !== 1) throw new Error(`expected 1 DOM row for full-text search, got ${domFullText}`);
    log("full-text search (cached)", "1 hit");

    // Enable persisted unlock (explicit opt-in) so the offline reload can be
    // tested; the app asks for confirmation, which we auto-accept in this test.
    await cdp.evaluate(`(() => {
      window.confirm = () => true;
      const box = document.getElementById('persist-key');
      box.checked = true;
      box.dispatchEvent(new Event('change', { bubbles: true }));
      return true;
    })()`);
    const persisted = await cdp.evaluate("localStorage.getItem('sv-persist')");
    if (persisted !== "1") throw new Error("persisted unlock was not enabled");
    log("persisted unlock", "enabled");

    // Offline: stop the relay, the already-cached content must still verify and
    // decrypt from OPFS, and the UI must keep the metadata view.
    await relay.close();
    log("relay stopped; downloading cached content offline");
    const offlineBytes = await decode(media.fileId);
    if (!offlineBytes.equals(Buffer.from(binPayload))) throw new Error("offline cached content mismatch");
    const beforeCount = (await cdp.evaluate("SV.list()")).length;
    await cdp.evaluate("SV.refresh().then(() => true)");
    const afterCount = (await cdp.evaluate("SV.list()")).length;
    if (beforeCount !== afterCount) throw new Error("offline refresh must not drop the local view");
    const offlineStatus = await cdp.evaluate("SV.status()");
    log("offline status", offlineStatus);

    // Reload with the relay down: the service worker serves the shell and the
    // persisted session must replay cached envelopes into the offline view.
    await cdp.send("Page.enable");
    await cdp.send("Page.reload", { ignoreCache: false });
    await waitFor(async () => cdp.evaluate("document.readyState === 'complete'"), 15_000, "reload");
    const title = await cdp.evaluate("document.title");
    if (!title.includes("SemanticVault")) throw new Error(`shell did not load after reload: ${title}`);
    await waitFor(async () => (await cdp.evaluate("SV.list().length")) === 2, 20_000, "offline persisted list");
    const offlineEntries = await cdp.evaluate("SV.list()");
    if (!offlineEntries.some((entry) => entry.path === "docs/note.md")) throw new Error("persisted offline view lost entries");
    const offlineReloadBytes = await decode(media.fileId);
    if (!offlineReloadBytes.equals(Buffer.from(binPayload))) throw new Error("offline reload download mismatch");
    log("offline persisted reload", `${offlineEntries.length} entries, content verified`);

    socket.close();
    process.stdout.write("BROWSER_E2E_OK\n");
  } finally {
    chrome.kill("SIGKILL");
    await alice.lock().catch(() => undefined);
  }
}

main().catch(async (error) => {
  process.stderr.write(`BROWSER_E2E_FAIL: ${error.stack ?? error}\n`);
  process.exit(1);
});
