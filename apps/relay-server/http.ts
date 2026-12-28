// Relay HTTP API.
//
// Trust model: the relay is honest-but-curious at best.  It authenticates
// devices, enforces ordering/quotas/rate limits and stores opaque ciphertext,
// but every response is re-verified by clients (signature, hash, MAC).  It
// never sees plaintext paths, names, tags, notes or content.

import * as http from "node:http";
import * as https from "node:https";
import * as fs from "node:fs";
import * as fsp from "node:fs/promises";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { blindIndex, hashHex } from "../../core/crypto/hash.ts";
import { SvError, toSvError, type ErrorCode } from "../../packages/protocol/errors.ts";
import { AUTH_MAX_SKEW_MS, checkTimestamp, parseAuthHeaders, requestSigningInput, validateNonce, buildSignaturePayload } from "../../packages/protocol/request-auth.ts";
import { canonicalJson } from "../../packages/protocol/canonical.ts";
import { validateEnvelope } from "../../core/crdt/ops.ts";
import { verify as verifySignature } from "../../core/crypto/device.ts";
import { DEFAULT_RELAY_LIMITS, RelayStore, type RelayConfig } from "./store.ts";

export interface RelayServerOptions {
  readonly port: number;
  readonly tls?: { readonly key: string; readonly cert: string };
  readonly host?: string;
  readonly dataDir: string;
  readonly webRoot?: string;
  readonly allowedOrigins?: readonly string[];
  readonly limits?: Partial<Omit<RelayConfig, "dataDir" | "now">>;
  readonly now?: () => number;
  readonly quiet?: boolean;
}

const MIME: Readonly<Record<string, string>> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".webmanifest": "application/manifest+json",
};

const STATUS_FOR: Readonly<Record<ErrorCode, number>> = {
  VAULT_LOCKED: 401,
  DEVICE_REVOKED: 403,
  PERMISSION_DENIED: 403,
  NOT_FOUND: 404,
  REMOTE_ONLY: 409,
  ALREADY_EXISTS: 409,
  NAME_CONFLICT: 409,
  CONTENT_CONFLICT: 409,
  STALE_VERSION: 409,
  HASH_MISMATCH: 400,
  MAC_VERIFICATION_FAILED: 400,
  DISK_FULL: 507,
  QUOTA_EXCEEDED: 429,
  NETWORK_UNAVAILABLE: 503,
  SYNC_PAUSED: 409,
  DEPENDENCY_MISSING: 409,
  UNSUPPORTED_OPERATION: 400,
  CORRUPT_METADATA: 500,
  OUTCOME_UNKNOWN: 500,
};

interface RateBucket {
  tokens: number;
  updatedAt: number;
}

export class RelayServer {
  private readonly server: http.Server;
  readonly store: RelayStore;
  private readonly options: RelayServerOptions;
  private readonly buckets = new Map<string, RateBucket>();
  private readonly now: () => number;
  private readonly webRoot: string | null;

  constructor(options: RelayServerOptions) {
    this.options = options;
    this.now = options.now ?? (() => Date.now());
    this.store = new RelayStore({
      dataDir: options.dataDir,
      quotaBytesPerVault: options.limits?.quotaBytesPerVault ?? DEFAULT_RELAY_LIMITS.quotaBytesPerVault,
      quotaObjectsPerVault: options.limits?.quotaObjectsPerVault ?? DEFAULT_RELAY_LIMITS.quotaObjectsPerVault,
      maxObjectBytes: options.limits?.maxObjectBytes ?? DEFAULT_RELAY_LIMITS.maxObjectBytes,
      maxOpsPerBatch: options.limits?.maxOpsPerBatch ?? DEFAULT_RELAY_LIMITS.maxOpsPerBatch,
      maxRequestBytes: options.limits?.maxRequestBytes ?? DEFAULT_RELAY_LIMITS.maxRequestBytes,
      now: this.now,
    });
    this.webRoot = options.webRoot ? path.resolve(options.webRoot) : null;
    const handler = (req: http.IncomingMessage, res: http.ServerResponse): void => {
      void this.handle(req, res).catch((error: unknown) => {
        try {
          if (!res.headersSent) {
            const sv = toSvError(error, "OUTCOME_UNKNOWN");
            this.sendJson(res, STATUS_FOR[sv.code] ?? 500, { error: sv.toJSON() });
          } else if (!res.writableEnded) {
            res.end();
          }
        } catch {
          res.destroy();
        }
      });
    };
    this.server = options.tls
      ? (https.createServer({ key: options.tls.key, cert: options.tls.cert }, handler) as unknown as http.Server)
      : http.createServer(handler);
    this.server.keepAliveTimeout = 30_000;
    this.server.on("clientError", (error: NodeJS.ErrnoException, socket: import("node:stream").Duplex) => {
      if (error.code === "ECONNRESET" || !socket.writable) {
        socket.destroy();
        return;
      }
      socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    });
  }

  get url(): string {
    const address = this.server.address();
    const port = typeof address === "object" && address ? address.port : this.options.port;
    return `${this.options.tls ? "https" : "http"}://${this.options.host ?? "127.0.0.1"}:${port}`;
  }

  async listen(): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      this.server.once("error", reject);
      this.server.listen(this.options.port, this.options.host ?? "127.0.0.1", () => resolve());
    });
  }

  async close(): Promise<void> {
    await new Promise<void>((resolve) => this.server.close(() => resolve()));
    this.store.close();
  }

  private setCors(req: http.IncomingMessage, res: http.ServerResponse): void {
    const origin = req.headers.origin;
    if (!origin) return;
    const allowed = this.options.allowedOrigins;
    if (allowed === undefined) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
    } else if (allowed.includes(origin)) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
    }
    res.setHeader("Access-Control-Allow-Headers", "content-type, x-sv-device, x-sv-vault, x-sv-timestamp, x-sv-nonce, x-sv-signature, content-range, if-none-match");
    res.setHeader("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, OPTIONS");
    res.setHeader("Access-Control-Expose-Headers", "x-sv-head-seq, content-range, accept-ranges");
    res.setHeader("Access-Control-Max-Age", "600");
  }

  private log(entry: Record<string, string | number>): void {
    if (this.options.quiet) return;
    process.stdout.write(`${JSON.stringify({ ts: this.now(), ...entry })}\n`);
  }

  private checkRate(deviceId: string): void {
    const bucket = this.buckets.get(deviceId) ?? { tokens: 120, updatedAt: this.now() };
    const elapsed = Math.max(0, this.now() - bucket.updatedAt);
    bucket.tokens = Math.min(240, bucket.tokens + (elapsed / 1000) * 40);
    bucket.updatedAt = this.now();
    if (bucket.tokens < 1) {
      throw new SvError("QUOTA_EXCEEDED", "request rate limit exceeded", { retryable: true });
    }
    bucket.tokens -= 1;
    this.buckets.set(deviceId, bucket);
  }

  private async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const started = this.now();
    const method = (req.method ?? "GET").toUpperCase();
    this.setCors(req, res);
    let routeLabel = "unmatched";
    let url: URL;
    try {
      url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    } catch {
      const sv = new SvError("UNSUPPORTED_OPERATION", "malformed request URL");
      this.sendJson(res, 400, { error: sv.toJSON() });
      return;
    }
    try {
      if (method === "OPTIONS") {
        res.writeHead(204).end();
        return;
      }
      if (method === "GET" && (url.pathname === "/health" || url.pathname === "/v1/health")) {
        routeLabel = "health";
        this.sendJson(res, 200, { ok: true, service: "semanticvault-relay", time: this.now() });
        return;
      }
      if (url.pathname === "/" || url.pathname.startsWith("/app")) {
        routeLabel = "static";
        await this.serveStatic(url, res);
        return;
      }
      if (url.pathname === "/v1/diagnostics") {
        routeLabel = "diagnostics";
        this.sendJson(res, 200, {
          vaults: this.store.listVaults().length,
          uptimeNote: "per-vault counters only; no content metadata is exposed",
        });
        return;
      }
      const body = await this.readBody(req);
      routeLabel = `${method} ${url.pathname}`;
      await this.dispatchApi(req, res, method, url, body);
    } catch (error) {
      const sv = toSvError(error, "OUTCOME_UNKNOWN");
      const status = STATUS_FOR[sv.code] ?? 500;
      if (status >= 500) this.log({ level: "error", route: routeLabel, code: sv.code, status, duration_ms: this.now() - started });
      this.sendJson(res, status, { error: sv.toJSON() });
    } finally {
      this.log({
        route: routeLabel,
        status: res.statusCode,
        duration_ms: this.now() - started,
        ...(res.getHeader("x-sv-device-pseudo") ? { device: String(res.getHeader("x-sv-device-pseudo")) } : {}),
      });
    }
  }

  private async dispatchApi(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    method: string,
    url: URL,
    body: Uint8Array,
  ): Promise<void> {
    const pathname = url.pathname;
    // ---- vault creation (self-signed by the first device)
    if (method === "POST" && pathname === "/v1/vaults") {
      const payload = parseJsonBody(body) as { vault_id?: unknown; device?: { device_id?: unknown; public_key?: unknown; name?: unknown }; recovery_proof?: unknown };
      if (typeof payload.vault_id !== "string" || !/^vlt_[0-9a-f]{32}$/u.test(payload.vault_id)) throw new SvError("PERMISSION_DENIED", "invalid vault id");
      const device = payload.device;
      if (!device || typeof device.device_id !== "string" || typeof device.public_key !== "string" || typeof device.name !== "string") {
        throw new SvError("PERMISSION_DENIED", "missing device registration");
      }
      const publicKey = parsePublicKey(device.public_key);
      const auth = this.authenticate(req, method, url, body, payload.vault_id, publicKey, device.device_id);
      this.checkRate(device.device_id);
      this.store.createVault(payload.vault_id, { deviceId: device.device_id, publicKeyHex: publicKey.hex, name: device.name });
      if (typeof payload.recovery_proof === "string" && /^[0-9a-f]{64}$/u.test(payload.recovery_proof)) {
        this.store.setRecoveryHash(payload.vault_id, hashHex(new TextEncoder().encode(payload.recovery_proof)));
      }
      this.sendJson(res, 201, { vault_id: payload.vault_id, head_seq: 0 });
      void auth;
      return;
    }
    // ---- device enrollment (authorized by an existing device)
    const enrollMatch = /^\/v1\/vaults\/(vlt_[0-9a-f]{32})\/devices$/u.exec(pathname);
    if (method === "POST" && enrollMatch) {
      const vaultId = enrollMatch[1]!;
      const payload = parseJsonBody(body) as {
        device?: { device_id?: unknown; public_key?: unknown; name?: unknown };
        enrollment?: { authorizer?: unknown; expires_at?: unknown; nonce?: unknown; signature?: unknown };
      };
      if (!payload.device || typeof payload.device.device_id !== "string" || typeof payload.device.public_key !== "string" || typeof payload.device.name !== "string") {
        throw new SvError("PERMISSION_DENIED", "missing device registration");
      }
      const enrollment = payload.enrollment;
      if (!enrollment || typeof enrollment.authorizer !== "string" || typeof enrollment.expires_at !== "number" || typeof enrollment.nonce !== "string" || typeof enrollment.signature !== "string") {
        throw new SvError("PERMISSION_DENIED", "missing enrollment authorization");
      }
      const authorizerId = enrollment.authorizer;
      const authorizer = this.store.requireActiveDevice(vaultId, authorizerId);
      if (enrollment.expires_at < this.now()) throw new SvError("PERMISSION_DENIED", "enrollment authorization has expired");
      const signInput = canonicalJson({
        domain: "sv1/enroll",
        vault_id: vaultId,
        device_id: payload.device.device_id,
        public_key: payload.device.public_key,
        name: payload.device.name,
        authorizer: authorizerId,
        expires_at: enrollment.expires_at,
        nonce: enrollment.nonce,
      });
      if (!verifySignature(Buffer.from(enrollment.signature, "base64url"), new TextEncoder().encode(signInput), hexToBytes(authorizer.public_key))) {
        throw new SvError("PERMISSION_DENIED", "enrollment authorization signature is invalid");
      }
      this.store.addDevice(vaultId, {
        deviceId: payload.device.device_id,
        publicKeyHex: parsePublicKey(payload.device.public_key).hex,
        name: payload.device.name,
      });
      this.sendJson(res, 201, { enrolled: true, device_id: payload.device.device_id });
      return;
    }
    // ---- recovery enrollment (proof of the vault recovery key)
    const recoverMatch = /^\/v1\/vaults\/(vlt_[0-9a-f]{32})\/recover$/u.exec(pathname);
    if (method === "POST" && recoverMatch) {
      const vaultId = recoverMatch[1]!;
      const payload = parseJsonBody(body) as {
        proof?: unknown;
        device?: { device_id?: unknown; public_key?: unknown; name?: unknown };
      };
      if (typeof payload.proof !== "string" || !/^[0-9a-f]{64}$/u.test(payload.proof)) throw new SvError("PERMISSION_DENIED", "invalid recovery proof");
      if (!payload.device || typeof payload.device.device_id !== "string" || typeof payload.device.public_key !== "string" || typeof payload.device.name !== "string") {
        throw new SvError("PERMISSION_DENIED", "missing device registration");
      }
      const publicKey = parsePublicKey(payload.device.public_key);
      this.store.recoverDevice(vaultId, hashHex(new TextEncoder().encode(payload.proof)), {
        deviceId: payload.device.device_id,
        publicKeyHex: publicKey.hex,
        name: payload.device.name,
      });
      this.sendJson(res, 201, { recovered: true, device_id: payload.device.device_id });
      return;
    }
    // ---- revoke device
    const revokeMatch = /^\/v1\/vaults\/(vlt_[0-9a-f]{32})\/devices\/(dev_[0-9a-f]{32})\/revoke$/u.exec(pathname);
    if (method === "POST" && revokeMatch) {
      const vaultId = revokeMatch[1]!;
      const target = revokeMatch[2]!;
      const auth = this.authenticateRequest(req, method, url, body, vaultId);
      if (auth.deviceId === target) throw new SvError("PERMISSION_DENIED", "a device cannot revoke itself");
      this.store.requireActiveDevice(vaultId, auth.deviceId);
      this.store.revokeDevice(vaultId, target);
      this.sendJson(res, 200, { revoked: true, device_id: target });
      return;
    }
    // ---- vault-scoped routes
    const vaultMatch = /^\/v1\/vaults\/(vlt_[0-9a-f]{32})(\/.*)?$/u.exec(pathname);
    if (!vaultMatch) throw new SvError("NOT_FOUND", "unknown endpoint");
    const vaultId = vaultMatch[1]!;
    const rest = vaultMatch[2] ?? "";
    if (method === "GET" && rest === "/head") {
      const auth = this.authenticateRequest(req, method, url, body, vaultId);
      this.store.requireActiveDevice(vaultId, auth.deviceId);
      const stats = this.store.stats(vaultId);
      this.sendJson(res, 200, { head_seq: stats.headSeq, devices: stats.devices, objects: stats.objects, bytes: stats.bytes });
      return;
    }
    if (method === "POST" && rest === "/ops") {
      const auth = this.authenticateRequest(req, method, url, body, vaultId);
      this.store.requireActiveDevice(vaultId, auth.deviceId);
      this.checkRate(auth.deviceId);
      const payload = parseJsonBody(body) as { envelopes?: unknown };
      if (!Array.isArray(payload.envelopes)) throw new SvError("UNSUPPORTED_OPERATION", "envelopes must be an array");
      const envelopes = payload.envelopes.map((raw) => validateEnvelope(raw));
      const result = this.store.appendOps(vaultId, envelopes);
      this.sendJson(res, 200, { accepted: result.accepted, duplicated: result.duplicated, head_seq: result.headSeq });
      return;
    }
    if (method === "GET" && rest === "/ops") {
      const auth = this.authenticateRequest(req, method, url, body, vaultId);
      this.store.requireActiveDevice(vaultId, auth.deviceId);
      const since = Number(url.searchParams.get("since") ?? "0");
      const limit = Number(url.searchParams.get("limit") ?? "200");
      if (!Number.isSafeInteger(since) || since < 0 || !Number.isSafeInteger(limit) || limit < 1) throw new SvError("UNSUPPORTED_OPERATION", "invalid paging parameters");
      const result = this.store.fetchOps(vaultId, since, limit);
      this.sendJson(res, 200, result);
      return;
    }
    if (method === "POST" && rest === "/objects/missing") {
      const auth = this.authenticateRequest(req, method, url, body, vaultId);
      this.store.requireActiveDevice(vaultId, auth.deviceId);
      const payload = parseJsonBody(body) as { ids?: unknown };
      if (!Array.isArray(payload.ids) || payload.ids.some((id) => typeof id !== "string" || !/^[0-9a-f]{64}$/u.test(id))) {
        throw new SvError("UNSUPPORTED_OPERATION", "ids must be an array of storage object ids");
      }
      this.sendJson(res, 200, { missing: this.store.missingObjects(vaultId, payload.ids as string[]) });
      return;
    }
    const objectMatch = /^\/objects\/([0-9a-f]{64})$/u.exec(rest);
    if (objectMatch) {
      const storageObjectId = objectMatch[1]!;
      const auth = this.authenticateRequest(req, method, url, body, vaultId);
      this.store.requireActiveDevice(vaultId, auth.deviceId);
      if (method === "PUT") {
        this.checkRate(auth.deviceId);
        if (body.length === 0) throw new SvError("UNSUPPORTED_OPERATION", "empty object bodies are not accepted");
        const result = await this.store.putObject(vaultId, storageObjectId, body);
        this.sendJson(res, result.created ? 201 : 200, { storage_object_id: storageObjectId, bytes: result.bytes, created: result.created });
        return;
      }
      if (method === "GET" || method === "HEAD") {
        const bytes = await this.store.getObject(vaultId, storageObjectId);
        if (!bytes) throw new SvError("NOT_FOUND", "object not found");
        const range = parseRange(req.headers.range, bytes.length);
        if (range) {
          const slice = bytes.subarray(range.start, range.end + 1);
          res.writeHead(206, {
            "content-type": "application/octet-stream",
            "content-length": String(slice.length),
            "content-range": `bytes ${range.start}-${range.end}/${bytes.length}`,
            "accept-ranges": "bytes",
            "cache-control": "no-store",
          });
          if (method === "HEAD") res.end();
          else res.end(slice);
        } else {
          res.writeHead(200, {
            "content-type": "application/octet-stream",
            "content-length": String(bytes.length),
            "accept-ranges": "bytes",
            "cache-control": "no-store",
          });
          if (method === "HEAD") res.end();
          else res.end(bytes);
        }
        return;
      }
    }
    if (method === "GET" && rest === "/stats") {
      const auth = this.authenticateRequest(req, method, url, body, vaultId);
      this.store.requireActiveDevice(vaultId, auth.deviceId);
      this.sendJson(res, 200, this.store.stats(vaultId));
      return;
    }
    throw new SvError("NOT_FOUND", "unknown endpoint");
  }

  // ------------------------------------------------------------- auth helpers
  private authenticateRequest(req: http.IncomingMessage, method: string, url: URL, body: Uint8Array, vaultId: string): { deviceId: string } {
    const headers = parseAuthHeaders(req.headers as Record<string, string | string[] | undefined>);
    if (headers["x-sv-vault"] !== vaultId) throw new SvError("PERMISSION_DENIED", "vault header does not match the route");
    const device = this.store.getDevice(vaultId, headers["x-sv-device"]);
    const publicKey = device ? hexToBytes(device.public_key) : parsePublicKey("00".repeat(32)).raw;
    const auth = this.authenticate(req, method, url, body, vaultId, { raw: publicKey, hex: device?.public_key ?? "" }, headers["x-sv-device"]);
    return { deviceId: auth.deviceId };
  }

  private authenticate(
    req: http.IncomingMessage,
    method: string,
    url: URL,
    body: Uint8Array,
    vaultId: string,
    publicKey: { raw: Uint8Array; hex: string },
    expectedDeviceId: string,
  ): { deviceId: string } {
    const headers = parseAuthHeaders(req.headers as Record<string, string | string[] | undefined>);
    if (headers["x-sv-device"] !== expectedDeviceId) throw new SvError("PERMISSION_DENIED", "device header mismatch");
    if (headers["x-sv-vault"] !== vaultId) throw new SvError("PERMISSION_DENIED", "vault header mismatch");
    const timestamp = checkTimestamp(headers["x-sv-timestamp"], this.now());
    const nonce = validateNonce(headers["x-sv-nonce"]);
    const bodyBlake3 = hashHex(body);
    const payload = buildSignaturePayload({
      deviceId: headers["x-sv-device"],
      vaultId,
      method,
      pathAndQuery: url.pathname + (url.search === "" ? "" : url.search),
      timestamp,
      nonce,
      bodyBlake3,
    });
    const signature = Buffer.from(headers["x-sv-signature"], "base64url");
    if (!verifySignature(new Uint8Array(signature), requestSigningInput(payload), publicKey.raw)) {
      throw new SvError("PERMISSION_DENIED", "request signature is invalid");
    }
    this.store.rememberNonce(headers["x-sv-device"], nonce, this.now());
    resDevice(req, headers["x-sv-device"]);
    return { deviceId: headers["x-sv-device"] };
  }

  // -------------------------------------------------------------- http utils
  private async readBody(req: http.IncomingMessage): Promise<Uint8Array> {
    const declared = Number(req.headers["content-length"] ?? "0");
    const max = this.store.config.maxRequestBytes;
    if (Number.isFinite(declared) && declared > max) throw new SvError("UNSUPPORTED_OPERATION", "request body exceeds the configured maximum");
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of req) {
      const buffer = chunk as Buffer;
      total += buffer.length;
      if (total > max) throw new SvError("UNSUPPORTED_OPERATION", "request body exceeds the configured maximum");
      chunks.push(buffer);
    }
    return Buffer.concat(chunks);
  }

  private sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
    const text = JSON.stringify(payload);
    res.writeHead(status, {
      "content-type": "application/json; charset=utf-8",
      "content-length": String(Buffer.byteLength(text)),
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    });
    res.end(text);
  }

  private async serveStatic(url: URL, res: http.ServerResponse): Promise<void> {
    if (!this.webRoot) {
      this.sendJson(res, 404, { error: { code: "NOT_FOUND", message: "no web build is being served" } });
      return;
    }
    let relative = url.pathname === "/" ? "/app/index.html" : url.pathname;
    if (relative.startsWith("/app")) relative = relative.slice(4) || "/index.html";
    if (relative === "" || relative === "/") relative = "/index.html";
    const resolved = path.resolve(this.webRoot, `.${relative}`);
    if (!resolved.startsWith(`${this.webRoot}${path.sep}`) && resolved !== path.join(this.webRoot, "index.html")) {
      this.sendJson(res, 403, { error: { code: "PERMISSION_DENIED", message: "path traversal" } });
      return;
    }
    let target = resolved;
    let stat = await fsp.stat(target).catch(() => null);
    if (!stat && !relative.endsWith(".html")) {
      target = path.join(this.webRoot, "index.html");
      stat = await fsp.stat(target).catch(() => null);
    }
    if (!stat || !stat.isFile()) {
      this.sendJson(res, 404, { error: { code: "NOT_FOUND", message: "not found" } });
      return;
    }
    const ext = path.extname(target).toLowerCase();
    const body = await fsp.readFile(target);
    res.writeHead(200, {
      "content-type": MIME[ext] ?? "application/octet-stream",
      "content-length": String(body.length),
      "cache-control": ext === ".html" ? "no-cache" : "public, max-age=300",
      "x-content-type-options": "nosniff",
      // Strict CSP: the app never executes imported content and only loads its own bundle.
      "content-security-policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
      "referrer-policy": "no-referrer",
      "x-frame-options": "DENY",
    });
    res.end(body);
  }
}

function resDevice(req: http.IncomingMessage, deviceId: string): void {
  void req;
  void deviceId;
}

function parseJsonBody(body: Uint8Array): Record<string, unknown> {
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(body);
    const parsed = JSON.parse(text) as unknown;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error("not an object");
    return parsed as Record<string, unknown>;
  } catch (cause) {
    throw new SvError("UNSUPPORTED_OPERATION", "request body is not a JSON object", { cause });
  }
}

function parsePublicKey(value: string): { raw: Uint8Array; hex: string } {
  let raw: Uint8Array;
  try {
    raw = new Uint8Array(Buffer.from(value, "base64url"));
  } catch (cause) {
    throw new SvError("PERMISSION_DENIED", "invalid public key encoding", { cause });
  }
  if (raw.length !== 32) throw new SvError("PERMISSION_DENIED", "public key must be 32 bytes");
  return { raw, hex: Buffer.from(raw).toString("hex") };
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function parseRange(header: string | undefined, total: number): { start: number; end: number } | null {
  if (!header) return null;
  const match = /^bytes=(\d+)-(\d*)$/u.exec(header.trim());
  if (!match) return null;
  const start = Number(match[1]);
  const end = match[2] === "" ? total - 1 : Number(match[2]);
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || end < start || end >= total) return null;
  return { start, end };
}

export { AUTH_MAX_SKEW_MS, blindIndex };
