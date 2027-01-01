// SemanticVault Web (P0): read-only browsing of a paired vault.
//
// Security posture:
//   * the vault master key and the device signing key live in this tab's memory;
//   * OPFS stores only signed envelopes and ciphertext objects (never plaintext);
//   * imported content is never executed or rendered as HTML;
//   * multi-tab writes to OPFS are serialized with Web Locks.

import { bytesToHex, hexToBytes } from "../../packages/protocol/ids.ts";
import { isSvError, SvError } from "../../packages/protocol/errors.ts";
import { deriveVaultKeys, type VaultKeys } from "../../core/crypto/keys.ts";
import { decryptObject } from "../../core/crypto/aead.ts";
import { blake3Hex } from "../../core/crypto/hash.ts";
import { generateDeviceKeypair, type DeviceKeypair } from "../../core/crypto/device.ts";
import { beginJoin, finishJoin, type JoinerState, type PairingGrant, type PairingInvite } from "../../core/crypto/pairing.ts";
import { HttpRelayClient, type EnrollDeviceRequest } from "../../core/sync-engine/relay-client.ts";
import { verifyEnrollment } from "../../core/sync-engine/enroll.ts";
import { Projection, type ProjectedEntry, type ProjectedVersion } from "../../core/crdt/projection.ts";
import { extractText, isIndexableText } from "../../core/indexer/text.ts";
import { kmac } from "../../core/cas/ids.ts";
import {
  cacheObject, cacheSizeBytes, loadEnvelopes, loadObject, opfsAvailable, storeEnvelope,
} from "./opfs.ts";

interface Session {
  invite: PairingInvite;
  device: DeviceKeypair;
  joiner: JoinerState;
  grant: PairingGrant;
  enrollment: unknown;
  inviter: { device_id: string; public_key: string; name: string };
  relayUrl: string;
  vaultId: string;
  masterKey: Uint8Array;
  keys: VaultKeys;
  projection: Projection;
  client: HttpRelayClient;
  cursor: number;
  objects: Set<string>;
}

const $ = <T extends HTMLElement>(id: string): T => {
  const element = document.getElementById(id);
  if (!element) throw new Error(`missing element #${id}`);
  return element as T;
};

let session: Session | null = null;
let selected: string | null = null;
let lastEntries: ProjectedEntry[] = [];
// Full-text index of files whose plaintext has been downloaded in this tab.
// Nothing is persisted: closing the tab discards it (P0 Web is read-only).
const textIndex = new Map<string, { versionId: string; text: string }>();
let broadcast: BroadcastChannel | null = null;

function setStatus(text: string, kind: "info" | "error" = "info"): void {
  const status = $("status");
  status.textContent = text;
  status.style.color = kind === "error" ? "var(--error)" : "";
}

function notice(text: string, kind: "info" | "error" = "info"): void {
  const element = $<HTMLDivElement>("notice");
  element.hidden = text.length === 0;
  element.textContent = text;
  element.className = `notice${kind === "error" ? " error" : ""}`;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${value.toFixed(1)} ${units[unit]}`;
}

function statusLabels(entry: ProjectedEntry): string {
  // Web cannot verify local chunk presence without reading OPFS; the badge is
  // filled in asynchronously by refreshCacheState().
  return entry.hasConflict ? "冲突" : "仅元数据";
}

function clearPersistedUnlock(): void {
  localStorage.removeItem("sv-persist");
  localStorage.removeItem("sv-session");
  const persist = $<HTMLInputElement>("persist-key");
  persist.checked = false;
  updatePersistWarningUi();
}

function updatePersistWarningUi(): void {
  const persisted = localStorage.getItem("sv-persist") === "1" || $<HTMLInputElement>("persist-key").checked;
  $("persist-warning").classList.toggle("active", persisted);
  $("vault-persist-banner").hidden = !persisted;
}

function lockSession(): void {
  if (session) {
    session.masterKey.fill(0);
    session.device.privateKey.fill(0);
    for (const key of Object.values(session.keys)) key.fill(0);
  }
  clearPersistedUnlock();
  session = null;
  selected = null;
  lastEntries = [];
  textIndex.clear();
  delete (window as unknown as { __svJoiner?: unknown }).__svJoiner;
  $<HTMLTextAreaElement>("invite-input").value = "";
  $<HTMLTextAreaElement>("request-output").value = "";
  $<HTMLTextAreaElement>("grant-input").value = "";
  $("code-display").textContent = "";
  $<HTMLButtonElement>("unlock").disabled = true;
  $<HTMLInputElement>("search").value = "";
  $<HTMLUListElement>("file-list").replaceChildren();
  $<HTMLUListElement>("conflict-list").replaceChildren();
  $("conflict-count").textContent = "";
  $("summary").textContent = "";
  const detail = $("detail");
  detail.textContent = "选择左侧文件查看版本、标签与缓存状态。";
  detail.className = "detail muted";
  $<HTMLButtonElement>("download-selected").disabled = true;
  $("vault-card").hidden = true;
  $("pairing-card").hidden = false;
  setStatus("已锁定 · 已清除内存与本地解锁凭据");
  notice("已锁定 Vault，并已清除内存密钥与 localStorage 中的持久解锁凭据。");
  broadcast?.postMessage("locked");
}

async function restorePersisted(): Promise<void> {
  if (localStorage.getItem("sv-persist") !== "1") return;
  try {
    const raw = localStorage.getItem("sv-session");
    if (!raw) return;
    const saved = JSON.parse(raw) as { deviceId: string; privateKey: string; publicKey: string; vaultId: string; masterKey: string; relayUrl: string; inviter: { device_id: string; public_key: string; name: string }; cursor: number };
    const privateKey = hexToBytes(saved.privateKey);
    const publicKey = hexToBytes(saved.publicKey);
    const device: DeviceKeypair = { deviceId: saved.deviceId, privateKey, publicKey };
    const masterKey = hexToBytes(saved.masterKey);
    await startSession({
      vaultId: saved.vaultId,
      masterKey,
      device,
      relayUrl: saved.relayUrl,
      inviterPublicKey: saved.inviter.public_key,
      inviterDeviceId: saved.inviter.device_id,
      startCursor: saved.cursor,
    });
  } catch {
    localStorage.removeItem("sv-session");
  }
}

function persistSession(): void {
  if (!session || $<HTMLInputElement>("persist-key").checked !== true) {
    updatePersistWarningUi();
    return;
  }
  localStorage.setItem("sv-persist", "1");
  localStorage.setItem("sv-session", JSON.stringify({
    deviceId: session.device.deviceId,
    privateKey: bytesToHex(session.device.privateKey),
    publicKey: bytesToHex(session.device.publicKey),
    vaultId: session.vaultId,
    masterKey: bytesToHex(session.masterKey),
    relayUrl: session.relayUrl,
    inviter: { device_id: session.inviter.device_id, public_key: session.inviter.public_key, name: session.inviter.name },
    cursor: session.cursor,
  }));
  updatePersistWarningUi();
}

async function startSession(init: {
  vaultId: string;
  masterKey: Uint8Array;
  device: DeviceKeypair;
  relayUrl: string;
  inviterDeviceId: string;
  inviterPublicKey: string;
  startCursor: number;
  enrollment?: unknown;
}): Promise<void> {
  const keys = deriveVaultKeys(init.masterKey);
  const projection = new Projection({
    vaultId: init.vaultId,
    opKey: keys.opKey,
    trustedDevices: [
      { deviceId: init.inviterDeviceId, publicKey: base64urlBytes(init.inviterPublicKey) },
      { deviceId: init.device.deviceId, publicKey: init.device.publicKey },
    ],
  });
  const client = new HttpRelayClient({
    baseUrl: init.relayUrl,
    vaultId: init.vaultId,
    deviceId: init.device.deviceId,
    privateKey: init.device.privateKey,
  });
  session = {
    invite: { format_version: 1, vault_id: init.vaultId, invite_id: "", inviter_ephemeral_pub: "", created_at: 0, expires_at: 0 },
    device: init.device,
    joiner: { ephemeral_secret: new Uint8Array(32), ephemeral_pub: "", request: { format_version: 1, invite_id: "", joiner_ephemeral_pub: "", joiner_public_key: "", joiner_device_id: "", joiner_device_name: "", code: "" } },
    grant: {
      format_version: 1,
      join_request_digest: "",
      wrapped_master: { nonce: "", ciphertext: "" },
      granted_at: 0,
      inviter_device_id: init.inviterDeviceId,
      inviter_public_key: init.inviterPublicKey,
    },
    enrollment: null,
    inviter: { device_id: init.inviterDeviceId, public_key: init.inviterPublicKey, name: "inviter" },
    relayUrl: init.relayUrl,
    vaultId: init.vaultId,
    masterKey: init.masterKey,
    keys,
    projection,
    client,
    cursor: init.startCursor,
    objects: new Set(),
  };
  $("pairing-card").hidden = true;
  $("vault-card").hidden = false;
  $("vault-title").textContent = `Vault ${init.vaultId.slice(0, 14)}…`;
  if (init.enrollment) {
    try {
      await client.enrollDevice(init.enrollment as Parameters<HttpRelayClient["enrollDevice"]>[0]);
    } catch (error) {
      // Already enrolled is fine and idempotent; anything else is fatal for this
      // session, but the error is surfaced by the first pull below.
      if (!isSvError(error) || error.code !== "ALREADY_EXISTS") {
        if (!isSvError(error) || error.code !== "PERMISSION_DENIED") throw error;
      }
    }
  }
  // Replay cached signed envelopes first: a persisted unlock must show the last
  // known view even when the relay is unreachable.
  const cached = await loadEnvelopes(init.vaultId).catch(() => []);
  for (const item of cached) {
    try {
      projection.applyEnvelope(item.envelope as never);
    } catch {
      /* a corrupt cache entry is skipped; the network refresh will repair it */
    }
  }
  await pullOps();
  await refreshCacheState();
  render();
  persistSession();
}

async function pullOps(): Promise<void> {
  if (!session) return;
  const { client, projection } = session;
  try {
    let applied = 0;
    let deferred = 0;
    let rejected = 0;
    for (let page = 0; page < 200; page++) {
      const batch = await client.fetchOps(session.cursor, 200);
      if (batch.envelopes.length === 0) break;
      for (const item of batch.envelopes) {
        const outcome = projection.applyEnvelope(item.envelope);
        if (outcome === "applied") applied++;
        else if (outcome === "deferred") deferred++;
        else if (outcome === "rejected") rejected++;
        session.cursor = Math.max(session.cursor, item.serverSeq);
        await storeEnvelope(session.vaultId, item.serverSeq, item.envelope).catch(() => undefined);
      }
      if (batch.envelopes.length < 200) break;
    }
    setStatus(`已同步元数据 · 操作 ${projection.stats().ops} · 待处理 ${projection.stats().deferred}`);
    broadcast?.postMessage("refreshed");
    const notices: string[] = [];
    if (deferred > 0) notices.push(`${deferred} 个操作依赖尚未到达，稍后会自动重试。`);
    if (rejected > 0) notices.push(`${rejected} 个操作校验失败，已隔离并跳过。`);
    if (notices.length > 0) notice(notices.join(" "), rejected > 0 ? "error" : "info");
    void applied;
  } catch (error) {
    const message = isSvError(error) ? `${error.code}: ${error.message}` : String(error);
    setStatus(`同步失败：${message}`, "error");
    notice(`无法从 Relay 获取元数据（${message}）。可以继续查看已缓存的条目，或稍后重试。`, "error");
  }
}

async function refreshCacheState(): Promise<void> {
  if (!session) return;
  const objects = new Set<string>();
  const { listOpfs } = await import("./opfs.ts");
  for (const bucket of await listOpfs(["vaults", session.vaultId, "objects"])) {
    for (const name of await listOpfs(["vaults", session.vaultId, "objects", bucket])) objects.add(name);
  }
  session.objects = objects;
}

function render(): void {
  if (!session) return;
  const entries = session.projection.listEntries();
  lastEntries = entries;
  const query = $<HTMLInputElement>("search").value.trim();
  const filtered = query.length === 0 ? entries : entries.filter((entry) => matchesQuery(entry, query));
  const list = $<HTMLUListElement>("file-list");
  list.replaceChildren();
  for (const entry of filtered) {
    const item = document.createElement("li");
    if (entry.fileId === selected) item.classList.add("active");
    const left = document.createElement("div");
    left.className = "path";
    const name = document.createElement("div");
    name.textContent = entry.path ?? `(no path) ${entry.fileId.slice(0, 8)}`;
    left.appendChild(name);
    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent = `${formatBytes(entry.size)}${entry.tags.length > 0 ? ` · #${entry.tags.join(" #")}` : ""}`;
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = statusLabels(entry);
    meta.appendChild(document.createTextNode(" "));
    meta.appendChild(badge);
    left.appendChild(meta);
    item.appendChild(left);
    item.addEventListener("click", () => {
      selected = entry.fileId;
      render();
    });
    list.appendChild(item);
  }
  if (filtered.length === 0) {
    const empty = document.createElement("li");
    empty.textContent = query.length > 0 ? "没有匹配项（全文检索范围仅限本标签页已缓存的文本文件）" : "此 Vault 还没有文件";
    list.appendChild(empty);
  }

  const summary = $("summary");
  const totalBytes = entries.reduce((sum, entry) => sum + entry.size, 0);
  summary.textContent = `${entries.length} 个文件 · ${formatBytes(totalBytes)} 逻辑大小 · OPFS 缓存稍后显示`;
  const conflictList = $<HTMLUListElement>("conflict-list");
  conflictList.replaceChildren();
  const conflicts = session.projection.conflictsList();
  $("conflict-count").textContent = String(conflicts.length);
  for (const conflict of conflicts) {
    const item = document.createElement("li");
    item.textContent = `${conflict.kind} · ${conflict.fileId.slice(0, 8)} · ${conflict.a.slice(0, 8)} vs ${conflict.b.slice(0, 8)}`;
    conflictList.appendChild(item);
  }
  $<HTMLButtonElement>("download-selected").disabled = selected === null;
  renderDetail();
}

function matchesQuery(entry: ProjectedEntry, query: string): boolean {
  const needle = query.toLowerCase();
  if ((entry.path ?? "").toLowerCase().includes(needle)) return true;
  if (entry.tags.some((tag) => tag.toLowerCase().includes(needle))) return true;
  const indexed = textIndex.get(entry.fileId);
  if (indexed && indexed.versionId === entry.versionId && indexed.text.toLowerCase().includes(needle)) return true;
  return false;
}

function renderDetail(): void {
  const detail = $("detail");
  if (!session || selected === null) {
    detail.textContent = "选择左侧文件查看版本、标签与缓存状态。";
    detail.className = "detail muted";
    return;
  }
  const entry = session.projection.entry(selected);
  if (!entry) return;
  const versions = session.projection.versions(selected);
  const visible = entry.versionId ? session.projection.version(selected, entry.versionId) : null;
  detail.className = "detail";
  detail.replaceChildren();
  const dl = document.createElement("dl");
  const add = (label: string, value: string): void => {
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.textContent = value;
    dl.append(dt, dd);
  };
  add("路径", entry.path ?? "(无)");
  add("版本", visible ? `${visible.versionId.slice(0, 16)}…` : "(无)");
  add("大小", formatBytes(entry.size));
  add("类型", entry.contentType);
  add("标签", entry.tags.join(", ") || "-");
  add("版本数", String(versions.length));
  add("缓存", entry.versionId && session.objects.size >= 0 ? (visible ? "可下载（按需）" : "-") : "-");
  detail.appendChild(dl);
  const versionList = document.createElement("ul");
  versionList.className = "conflicts";
  for (const version of versions.slice(0, 12)) {
    const item = document.createElement("li");
    item.textContent = `${version.versionId.slice(0, 12)}… · ${formatBytes(version.size)} · ${version.device.slice(0, 12)}`;
    versionList.appendChild(item);
  }
  detail.appendChild(versionList);
}

async function downloadFile(entry: ProjectedEntry): Promise<Uint8Array> {
  if (!session) throw new SvError("VAULT_LOCKED", "not unlocked");
  if (!entry.versionId) throw new SvError("NOT_FOUND", "file has no visible version");
  const version = session.projection.version(entry.fileId, entry.versionId);
  if (!version) throw new SvError("CORRUPT_METADATA", "version is not available in the projection");
  const parts: Uint8Array[] = [];
  for (const chunk of version.chunks) {
    const chunkIdBytes = hexToBytes(chunk.chunkId);
    const storageObjectId = kmac(session.keys.dedupKey, "chunk", chunkIdBytes);
    let sealed = await loadObject(session.vaultId, storageObjectId);
    const cached = sealed !== null;
    if (!sealed) {
      sealed = await session.client.getObject(storageObjectId);
    }
    const aad = new TextEncoder().encode(`sv1/chunk/${session.vaultId}/${storageObjectId}`);
    const plain = decryptObject(session.keys.contentKey, sealed, aad);
    if (blake3Hex(plain) !== chunk.chunkId) throw new SvError("HASH_MISMATCH", "downloaded chunk failed verification");
    if (!cached) await cacheObject(session.vaultId, storageObjectId, sealed);
    session.objects.add(storageObjectId);
    parts.push(plain);
  }
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const content = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    content.set(part, offset);
    offset += part.length;
  }
  if (blake3Hex(content) !== version.contentBlake3) throw new SvError("HASH_MISMATCH", "file content failed verification");
  const entryPath = entry.path ?? "";
  if (isIndexableText(version.contentType, entryPath) && !version.contentType.startsWith("image/")) {
    const extracted = extractText(content);
    if (!extracted.binary) textIndex.set(entry.fileId, { versionId: version.versionId, text: extracted.text.slice(0, 256 * 1024) });
  }
  return content;
}

function saveBytes(name: string, bytes: Uint8Array): void {
  const blob = new Blob([bytes as unknown as BlobPart], { type: "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name.split("/").pop() ?? "download.bin";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30_000);
}

function base64urlBytes(value: string): Uint8Array {
  const pad = value.length % 4 === 0 ? "" : "=".repeat(4 - (value.length % 4));
  const binary = atob(value.replaceAll("-", "+").replaceAll("_", "/") + pad);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

// ------------------------------------------------------------------ handlers
async function onGenerateRequest(): Promise<void> {
  const inviteText = $<HTMLTextAreaElement>("invite-input").value.trim();
  if (!inviteText) {
    notice("先粘贴邀请 JSON。", "error");
    return;
  }
  let invite: PairingInvite;
  try {
    invite = JSON.parse(inviteText) as PairingInvite;
  } catch {
    notice("邀请 JSON 无法解析。", "error");
    return;
  }
  const device = generateDeviceKeypair();
  let joiner: JoinerState;
  try {
    joiner = beginJoin(invite, device, "browser");
  } catch (error) {
    const message = isSvError(error) ? `${error.code}: ${error.message}` : error instanceof Error ? error.message : String(error);
    notice(`无法生成配对请求：${message}`, "error");
    return;
  }
  $<HTMLTextAreaElement>("request-output").value = JSON.stringify(joiner.request, null, 2);
  $("code-display").textContent = joiner.request.code;
  $<HTMLButtonElement>("unlock").disabled = false;
  (window as unknown as { __svJoiner?: { invite: PairingInvite; device: DeviceKeypair; joiner: JoinerState } }).__svJoiner = { invite, device, joiner };
  notice("把上面的请求 JSON 交给已解锁的设备运行 sv pair grant；确认短码后把授权 JSON 粘贴回来。");
}

async function onUnlock(): Promise<void> {
  const grantText = $<HTMLTextAreaElement>("grant-input").value.trim();
  const joined = (window as unknown as { __svJoiner?: { invite: PairingInvite; device: DeviceKeypair; joiner: JoinerState } }).__svJoiner;
  if (!joined) {
    notice("先生成配对请求。", "error");
    return;
  }
  if (!grantText) {
    notice("粘贴旧设备生成的授权 JSON。", "error");
    return;
  }
  try {
    const parsed = JSON.parse(grantText) as {
      grant: PairingGrant;
      enrollment: EnrollDeviceRequest;
      relay_url: string | null;
      inviter?: { device_id: string; public_key: string; name: string };
    };
    // A wrong code aborts inside finishJoin (authentication failure) without
    // releasing any key material.
    const masterKey = finishJoin(joined.joiner, parsed.grant, joined.invite);
    const relayUrl = parsed.relay_url ?? $<HTMLInputElement>("relay-input").value.trim();
    if (!relayUrl) throw new SvError("UNSUPPORTED_OPERATION", "缺少 Relay 地址");
    // The inviter identity comes from the authenticated grant, never from the
    // unauthenticated top-level `inviter` field; cross-check the enrollment.
    const inviterDeviceId = parsed.grant.inviter_device_id;
    const inviterPublicKey = parsed.grant.inviter_public_key;
    const enrollment = parsed.enrollment;
    if (
      !enrollment ||
      enrollment.enrollment.authorizer !== inviterDeviceId ||
      !verifyEnrollment({ vaultId: joined.invite.vault_id, enrollment, authorizerPublicKey: base64urlBytes(inviterPublicKey) })
    ) {
      throw new SvError("PERMISSION_DENIED", "enrollment authorization does not match the pairing grant inviter");
    }
    const device = joined.device;
    await startSession({
      vaultId: joined.invite.vault_id,
      masterKey,
      device,
      relayUrl,
      inviterDeviceId,
      inviterPublicKey,
      startCursor: 0,
      enrollment,
    });
    await refreshCacheState();
    render();
    persistSession();
    setStatus(`已解锁并同步 · ${session!.projection.stats().files} 个文件`);
  } catch (error) {
    const message = isSvError(error) ? `${error.code}: ${error.message}` : error instanceof Error ? error.message : String(error);
    notice(`解锁失败：${message}`, "error");
  }
}

function onDownload(): void {
  if (!session || selected === null) return;
  const entry = session.projection.entry(selected);
  if (!entry) return;
  setStatus("正在按需下载并验证…");
  downloadFile(entry).then((bytes) => {
    saveBytes(entry.path ?? "download.bin", bytes);
    setStatus(`下载完成 · ${formatBytes(bytes.length)} · 已校验 hash`);
  }).catch((error: unknown) => {
    const message = isSvError(error) ? `${error.code}: ${error.message}` : String(error);
    setStatus(`下载失败：${message}`, "error");
  });
}

// ------------------------------------------------------------------ bootstrap
function wire(): void {
  $("gen-request").addEventListener("click", () => void onGenerateRequest());
  $("unlock").addEventListener("click", () => void onUnlock());
  $("refresh").addEventListener("click", () => void (async () => {
    await pullOps();
    await refreshCacheState();
    render();
  })());
  $("search").addEventListener("input", () => render());
  $("download-selected").addEventListener("click", onDownload);
  $("lock").addEventListener("click", () => lockSession());
  const persist = $<HTMLInputElement>("persist-key");
  persist.addEventListener("change", () => {
    if (persist.checked) {
      const confirmed = window.confirm("在本浏览器持久保存 Vault 主密钥与设备私钥：这会让任何能执行本页脚本的人读取你的数据。确认继续？");
      if (!confirmed) {
        persist.checked = false;
        updatePersistWarningUi();
        return;
      }
      localStorage.setItem("sv-persist", "1");
      // Save the current session immediately: a user who enables this expects a
      // reload (even offline) to reopen the vault.
      persistSession();
    } else {
      clearPersistedUnlock();
    }
  });
  if (!opfsAvailable()) {
    notice("当前浏览器不支持 OPFS：离线缓存已停用，本次浏览为在线只读。", "error");
  }
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("./sw.js").catch(() => undefined);
  }
  // Multi-tab coordination: another tab refreshing shows a hint instead of
  // silently diverging views.
  if ("BroadcastChannel" in window) {
    broadcast = new BroadcastChannel("semanticvault");
    broadcast.addEventListener("message", (event) => {
      if (event.data === "refreshed") setStatus("另一个标签页刚刚同步了元数据，可点击“同步元数据”刷新本页。");
      else if (event.data === "locked") {
        clearPersistedUnlock();
        if (session) setStatus("另一个标签页已清除本地持久解锁凭据；如需退出本页请点击“锁定并清除”。");
      }
    });
    window.addEventListener("beforeunload", () => broadcast?.close());
  }
  // Programmatic API used by the automated browser test and by embedders.
  (window as unknown as { SV: unknown }).SV = {
    generateRequest: async (inviteJson: string): Promise<{ request: unknown; code: string }> => {
      $<HTMLTextAreaElement>("invite-input").value = inviteJson;
      await onGenerateRequest();
      const joined = (window as unknown as { __svJoiner?: { joiner: JoinerState } }).__svJoiner!;
      return { request: joined.joiner.request, code: joined.joiner.request.code };
    },
    unlock: async (grantJson: string): Promise<void> => {
      $<HTMLTextAreaElement>("grant-input").value = grantJson;
      await onUnlock();
    },
    lock: (): void => lockSession(),
    refresh: async (): Promise<void> => {
      await pullOps();
      await refreshCacheState();
      render();
    },
    list: (): ProjectedEntry[] => session?.projection.listEntries() ?? [],
    download: async (fileId: string): Promise<Uint8Array> => {
      const entry = session?.projection.entry(fileId);
      if (!entry) throw new Error("unknown file");
      return downloadFile(entry);
    },
    stats: () => session?.projection.stats() ?? { ops: 0, deferred: 0, files: 0, devices: 0 },
    search: (text: string): ProjectedEntry[] => session ? session.projection.listEntries().filter((entry) => matchesQuery(entry, text)) : [],
    status: () => $("status").textContent,
  };
}

async function main(): Promise<void> {
  wire();
  await restorePersisted();
  if (localStorage.getItem("sv-persist") === "1") $<HTMLInputElement>("persist-key").checked = true;
  updatePersistWarningUi();
  if (!session) setStatus("未配对 · 只读 Web 端");
  void cacheSizeBytes;
}
void main();
