// Shared public types, options, report shapes, and on-disk layout constants
// for the Vault API.

import type { Argon2Params } from "../crypto/keys.ts";
import type { ChunkerParams } from "../model/manifest.ts";

export const VAULT_FORMAT_VERSION = 1;
export const CONFIG_FILE = "vault.json";
export const KEY_FILE = "vault.key";
export const DEVICE_DIR = "devices";

export interface VaultConfig {
  readonly format_version: 1;
  readonly vault_id: string;
  readonly created_at: number;
  readonly device_id: string;
  readonly device_name: string;
}

export interface CreateVaultOptions {
  readonly dir: string;
  readonly passphrase: string;
  readonly deviceName?: string;
  readonly kdf?: Partial<Argon2Params>;
  readonly chunker?: ChunkerParams;
  readonly now?: () => number;
}

export interface OpenVaultOptions {
  readonly dir: string;
  readonly passphrase: string;
  readonly now?: () => number;
}

export interface ImportOptions {
  readonly path?: string;
  readonly tags?: readonly string[];
  readonly contentType?: string;
  readonly autoRename?: boolean;
  readonly pin?: boolean;
  readonly onProgress?: (bytes: number) => void;
  readonly fileId?: string;
}

export interface ImportResult {
  readonly fileId: string;
  readonly versionId: string;
  readonly path: string;
  readonly size: number;
  readonly contentBlake3: string;
  readonly created: boolean;
}

export interface DirectoryImportResult {
  readonly imported: number;
  readonly skipped: number;
  readonly files: { path: string; fileId: string; versionId: string; size: number }[];
}

export type LocalAvailability = "local" | "partial" | "remote";

export interface FileEntry {
  readonly fileId: string;
  readonly versionId: string;
  readonly path: string | null;
  readonly size: number;
  readonly contentType: string;
  readonly contentBlake3: string;
  readonly tags: readonly string[];
  readonly status: LocalAvailability;
  readonly pinned: boolean;
  readonly deleted: boolean;
  readonly hasConflict: boolean;
  readonly createdHlc: string;
  /** HLC of the visible version (used for modified-time filters). */
  readonly modifiedHlc: string;
}

export interface SearchQuery {
  readonly text?: string;
  readonly tags?: readonly string[];
  readonly contentType?: string;
  readonly minSize?: number;
  readonly maxSize?: number;
  readonly modifiedAfter?: number;
  readonly modifiedBefore?: number;
  readonly hasConflict?: boolean;
  readonly localOnly?: boolean;
  readonly includeDeleted?: boolean;
  readonly limit?: number;
}

export interface SearchHit {
  readonly fileId: string;
  readonly versionId: string;
  readonly path: string | null;
  readonly size: number;
  readonly contentType: string;
  readonly tags: readonly string[];
  readonly status: LocalAvailability;
  readonly snippet: string | null;
  readonly indexStale: boolean;
}

export interface ConflictRecord {
  readonly id: string;
  readonly kind: string;
  readonly fileId: string | null;
  readonly summary: string;
  readonly versionA: string | null;
  readonly versionB: string | null;
  readonly path: string | null;
  readonly detectedHlc: string;
}

export interface DeviceInfo {
  readonly deviceId: string;
  readonly name: string;
  readonly publicKey: string;
  readonly addedAt: number;
  readonly revokedAt: number | null;
  readonly isSelf: boolean;
}

export interface VerifyIssue {
  readonly severity: "error" | "warning";
  readonly kind:
    | "missing_object" | "chunk_mac_failed" | "content_hash_mismatch" | "manifest_invalid"
    | "manifest_missing" | "orphan_object" | "index_missing" | "index_stale" | "chunk_not_referenced";
  readonly detail: string;
  readonly fileId?: string;
  readonly versionId?: string;
  readonly chunkId?: string;
}

export interface VerifyReport {
  readonly checkedVersions: number;
  readonly checkedChunks: number;
  readonly deep: boolean;
  readonly issues: readonly VerifyIssue[];
  readonly orphanObjects: readonly string[];
  readonly ok: boolean;
}

export interface BackupReport {
  readonly dir: string;
  readonly vaultId: string;
  readonly files: number;
  readonly objects: number;
  readonly bytes: number;
  readonly databaseBlake3: string;
  readonly createdAt: number;
}
