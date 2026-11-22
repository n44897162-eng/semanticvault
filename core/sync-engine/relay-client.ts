// HTTP client for the relay.  Every request is signed; every response is
// treated as untrusted input by the caller (the sync engine verifies envelopes
// and ciphertext independently).

import { randomBytes } from "@noble/hashes/utils.js";
import { SvError, isSvError } from "../protocol/ids-shim.ts";
import { base64UrlEncode, bytesToHex } from "../../packages/protocol/ids.ts";
import { canonicalBytes } from "../../packages/protocol/canonical.ts";
import { buildSignaturePayload, requestSigningInput } from "../../packages/protocol/request-auth.ts";
import { blake3Hex } from "../crypto/hash.ts";
import { sign } from "../crypto/device.ts";
import type { OpEnvelope } from "../crdt/ops.ts";

export interface RelayHead {
  readonly head_seq: number;
  readonly devices: number;
  readonly objects: number;
  readonly bytes: number;
}

export interface FetchedOp {
  readonly serverSeq: number;
  readonly envelope: OpEnvelope;
}

export interface RelayTransport {
  createVault(publicKeyBase64: string, name: string, recoveryProof?: string): Promise<void>;
  enrollDevice(payload: EnrollDeviceRequest): Promise<void>;
  head(): Promise<RelayHead>;
  appendOps(envelopes: readonly OpEnvelope[]): Promise<{ accepted: number; duplicated: number; headSeq: number }>;
  fetchOps(since: number, limit: number): Promise<{ envelopes: FetchedOp[]; headSeq: number }>;
  missingObjects(ids: readonly string[]): Promise<string[]>;
  putObject(storageObjectId: string, bytes: Uint8Array): Promise<{ created: boolean }>;
  getObject(storageObjectId: string): Promise<Uint8Array>;
  headObject(storageObjectId: string): Promise<number>;
  revokeDevice(deviceId: string): Promise<void>;
  recoverDevice(proof: string, publicKeyBase64: string, name: string): Promise<void>;
}

export interface EnrollDeviceRequest {
  readonly device: { device_id: string; public_key: string; name: string };
  readonly enrollment: { authorizer: string; expires_at: number; nonce: string; signature: string };
}

export interface HttpRelayOptions {
  readonly baseUrl: string;
  readonly vaultId: string;
  readonly deviceId: string;
  readonly privateKey: Uint8Array;
  readonly fetchImpl?: typeof fetch;
  readonly now?: () => number;
  readonly maxAttempts?: number;
  readonly sleep?: (ms: number) => Promise<void>;
}

const defaultSleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

export class HttpRelayClient implements RelayTransport {
  private readonly options: HttpRelayOptions;
  private readonly base: string;
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(options: HttpRelayOptions) {
    this.options = options;
    this.base = options.baseUrl.replace(/\/+$/u, "");
    // Bind explicitly: browsers throw "Illegal invocation" when fetch is
    // detached from its global.
    this.fetchImpl = (options.fetchImpl ?? fetch).bind(globalThis);
    this.now = options.now ?? (() => Date.now());
    this.sleep = options.sleep ?? defaultSleep;
  }

  private async request(
    method: string,
    pathAndQuery: string,
    body?: unknown,
    opts: { retry?: boolean; raw?: Uint8Array; extraHeaders?: Record<string, string> } = {},
  ): Promise<Response> {
    const payloadBytes = opts.raw ?? (body === undefined ? new Uint8Array(0) : canonicalBytes(body as Record<string, unknown>));
    const bodyBytes = opts.raw ?? (body === undefined ? undefined : payloadBytes);
    const bodyHash = blake3Hex(payloadBytes);
    const attempts = opts.retry === false ? 1 : (this.options.maxAttempts ?? 4);
    let lastError: unknown;
    for (let attempt = 0; attempt < attempts; attempt++) {
      // A fresh timestamp and nonce per attempt: the relay rejects replayed
      // nonces, and a retried request is a new request.
      const timestamp = this.now();
      const nonce = bytesToHex(randomBytes(16));
      const payload = buildSignaturePayload({
        deviceId: this.options.deviceId,
        vaultId: this.options.vaultId,
        method,
        pathAndQuery,
        timestamp,
        nonce,
        bodyBlake3: bodyHash,
      });
      const signature = sign(requestSigningInput(payload), this.options.privateKey);
      const headers: Record<string, string> = {
        "x-sv-device": this.options.deviceId,
        "x-sv-vault": this.options.vaultId,
        "x-sv-timestamp": String(timestamp),
        "x-sv-nonce": nonce,
        "x-sv-signature": base64UrlEncode(signature),
      };
      if (bodyBytes !== undefined) headers["content-type"] = "application/json";
      for (const [name, value] of Object.entries(opts.extraHeaders ?? {})) headers[name] = value;
      try {
        const response = await this.fetchImpl(`${this.base}${pathAndQuery}`, {
          method,
          headers,
          ...(bodyBytes !== undefined ? { body: bodyBytes as unknown as BodyInit } : {}),
        });
        if (response.status >= 500 || response.status === 429) {
          lastError = new SvError("NETWORK_UNAVAILABLE", `relay responded ${response.status}`, { retryable: true });
          if (attempt + 1 < attempts) {
            await this.sleep(this.backoffMs(attempt));
            continue;
          }
        }
        return response;
      } catch (error) {
        lastError = error;
        if (attempt + 1 < attempts) {
          await this.sleep(this.backoffMs(attempt));
          continue;
        }
      }
    }
    const causeMessage = lastError instanceof Error ? lastError.message : String(lastError);
    throw new SvError("NETWORK_UNAVAILABLE", `relay is unreachable: ${causeMessage}`, { cause: lastError, retryable: true });
  }

  private backoffMs(attempt: number): number {
    const base = Math.min(8000, 250 * 2 ** attempt);
    return Math.round(base * (0.5 + Math.random() * 0.5));
  }

  private async decodeError(response: Response): Promise<SvError> {
    interface ErrorBody {
      error?: { code?: string; message?: string; hint?: string; retryable?: boolean };
    }
    let parsed: ErrorBody | null = null;
    try {
      parsed = (await response.json()) as ErrorBody;
    } catch {
      /* non-JSON error body */
    }
    const code = parsed?.error?.code;
    const allowed = code && /^[A-Z_]+$/u.test(code) ? code : "OUTCOME_UNKNOWN";
    return new SvError(allowed as never, parsed?.error?.message ?? `relay responded ${response.status}`, {
      ...(parsed?.error?.hint ? { hint: parsed.error.hint } : {}),
      retryable: parsed?.error?.retryable ?? response.status >= 500,
    });
  }

  async createVault(publicKeyBase64: string, name: string, recoveryProofValue?: string): Promise<void> {
    const response = await this.request("POST", "/v1/vaults", {
      vault_id: this.options.vaultId,
      device: { device_id: this.options.deviceId, public_key: publicKeyBase64, name },
      ...(recoveryProofValue ? { recovery_proof: recoveryProofValue } : {}),
    }, { retry: false });
    if (!response.ok) throw await this.decodeError(response);
  }

  async recoverDevice(proof: string, publicKeyBase64: string, name: string): Promise<void> {
    const response = await this.request("POST", `/v1/vaults/${this.options.vaultId}/recover`, {
      proof,
      device: { device_id: this.options.deviceId, public_key: publicKeyBase64, name },
    }, { retry: false });
    if (!response.ok) throw await this.decodeError(response);
  }

  async enrollDevice(payload: EnrollDeviceRequest): Promise<void> {
    const response = await this.request("POST", `/v1/vaults/${this.options.vaultId}/devices`, payload, { retry: false });
    if (!response.ok) throw await this.decodeError(response);
  }

  async head(): Promise<RelayHead> {
    const response = await this.request("GET", `/v1/vaults/${this.options.vaultId}/head`);
    if (!response.ok) throw await this.decodeError(response);
    const json = (await response.json()) as RelayHead;
    if (!Number.isSafeInteger(json.head_seq)) throw new SvError("CORRUPT_METADATA", "relay returned an invalid head sequence");
    return json;
  }

  async appendOps(envelopes: readonly OpEnvelope[]): Promise<{ accepted: number; duplicated: number; headSeq: number }> {
    const response = await this.request("POST", `/v1/vaults/${this.options.vaultId}/ops`, { envelopes });
    if (!response.ok) throw await this.decodeError(response);
    const json = (await response.json()) as { accepted: number; duplicated: number; head_seq: number };
    return { accepted: Number(json.accepted), duplicated: Number(json.duplicated), headSeq: Number(json.head_seq) };
  }

  async fetchOps(since: number, limit: number): Promise<{ envelopes: FetchedOp[]; headSeq: number }> {
    const response = await this.request("GET", `/v1/vaults/${this.options.vaultId}/ops?since=${since}&limit=${limit}`);
    if (!response.ok) throw await this.decodeError(response);
    const json = (await response.json()) as { envelopes?: { serverSeq: number; envelope: unknown }[]; headSeq: number };
    if (!Array.isArray(json.envelopes)) throw new SvError("CORRUPT_METADATA", "relay returned malformed operations");
    return {
      headSeq: Number(json.headSeq),
      envelopes: json.envelopes.map((entry) => ({ serverSeq: Number(entry.serverSeq), envelope: entry.envelope as OpEnvelope })),
    };
  }

  async missingObjects(ids: readonly string[]): Promise<string[]> {
    const response = await this.request("POST", `/v1/vaults/${this.options.vaultId}/objects/missing`, { ids });
    if (!response.ok) throw await this.decodeError(response);
    const json = (await response.json()) as { missing?: unknown };
    if (!Array.isArray(json.missing)) throw new SvError("CORRUPT_METADATA", "relay returned malformed object inventory");
    return json.missing as string[];
  }

  async putObject(storageObjectId: string, bytes: Uint8Array): Promise<{ created: boolean }> {
    const response = await this.request("PUT", `/v1/vaults/${this.options.vaultId}/objects/${storageObjectId}`, undefined, { raw: bytes });
    if (!response.ok) throw await this.decodeError(response);
    return { created: response.status === 201 };
  }

  async headObject(storageObjectId: string): Promise<number> {
    const response = await this.request("HEAD", `/v1/vaults/${this.options.vaultId}/objects/${storageObjectId}`);
    if (!response.ok) throw await this.decodeError(response);
    const length = Number(response.headers.get("content-length") ?? "0");
    if (!Number.isSafeInteger(length) || length <= 0) throw new SvError("CORRUPT_METADATA", "relay returned an invalid object length");
    return length;
  }

  /**
   * Resumable object download: asks the relay for the remaining bytes after a
   * mid-transfer failure, so a dropped connection does not restart the whole
   * chunk.  The caller still verifies MAC and plaintext hash before adopting.
   */
  async getObject(storageObjectId: string): Promise<Uint8Array> {
    const total = await this.headObject(storageObjectId);
    if (total > 16 * 1024 * 1024) throw new SvError("UNSUPPORTED_OPERATION", "relay object exceeds the accepted size");
    let received = 0;
    let buffer = new Uint8Array(total);
    const attempts = this.options.maxAttempts ?? 4;
    for (let attempt = 0; attempt < attempts; attempt++) {
      try {
        const path = `/v1/vaults/${this.options.vaultId}/objects/${storageObjectId}`;
        const response = await this.request("GET", path, undefined, {
          retry: false,
          extraHeaders: received > 0 ? { range: `bytes=${received}-` } : undefined,
        });
        if (!response.ok) throw await this.decodeError(response);
        const bytes = new Uint8Array(await response.arrayBuffer());
        if (response.status === 200 && received > 0) {
          // Relay ignored the range: start over rather than corrupting the buffer.
          buffer = new Uint8Array(Math.max(total, bytes.length));
          buffer.set(bytes, 0);
          received = bytes.length;
        } else {
          if (received + bytes.length > buffer.length && response.status === 206) {
            const grown = new Uint8Array(received + bytes.length);
            grown.set(buffer.subarray(0, received), 0);
            buffer = grown;
          }
          buffer.set(bytes, received);
          received += bytes.length;
        }
        if (received >= total) return buffer.subarray(0, received);
        if (bytes.length === 0) throw new SvError("NETWORK_UNAVAILABLE", "relay returned an empty range", { retryable: true });
      } catch (error) {
        if (attempt + 1 >= attempts) throw isSvError(error) ? error : new SvError("NETWORK_UNAVAILABLE", String(error), { retryable: true });
        await this.sleep(this.backoffMs(attempt));
      }
    }
    throw new SvError("NETWORK_UNAVAILABLE", "object download did not complete", { retryable: true });
  }

  async revokeDevice(deviceId: string): Promise<void> {
    const response = await this.request("POST", `/v1/vaults/${this.options.vaultId}/devices/${deviceId}/revoke`, {});
    if (!response.ok) throw await this.decodeError(response);
  }

}