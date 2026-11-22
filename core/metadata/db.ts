// Low-level SQLite handle: pragmas, transactional migrations, backup and the
// short-transaction helper used by every write path.

import { DatabaseSync } from "node:sqlite";
import * as fs from "node:fs";
import * as path from "node:path";
import { SvError } from "../protocol/ids-shim.ts";
import { blake3Hex } from "../crypto/hash.ts";
import { LATEST_SCHEMA_VERSION, MIGRATIONS } from "./schema.ts";
import { crashPoint } from "../testing/faults.ts";

export interface VaultDbOpenOptions {
  readonly dbPath: string;
  readonly backupDir?: string;
  readonly readOnly?: boolean;
  readonly now?: () => number;
}

export class VaultDb {
  readonly db: DatabaseSync;
  readonly dbPath: string;
  private txDepth = 0;
  private readonly statements = new Map<string, import("node:sqlite").StatementSync>();

  private constructor(db: DatabaseSync, dbPath: string) {
    this.db = db;
    this.dbPath = dbPath;
  }

  get inTransaction(): boolean {
    return this.txDepth > 0;
  }

  static open(options: VaultDbOpenOptions): VaultDb {
    const { dbPath } = options;
    fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });
    const db = new DatabaseSync(dbPath, { timeout: 5000 });
    const handle = new VaultDb(db, dbPath);
    handle.configure();
    handle.migrate(options.backupDir, options.now ?? (() => Date.now()));
    return handle;
  }

  /** In-memory database for tests and Web read-only replay. */
  static openMemory(): VaultDb {
    const db = new DatabaseSync(":memory:");
    const handle = new VaultDb(db, ":memory:");
    handle.configure();
    handle.migrate(undefined, () => Date.now());
    return handle;
  }

  private configure(): void {
    this.db.exec("PRAGMA foreign_keys = ON");
    this.db.exec("PRAGMA busy_timeout = 5000");
    this.db.exec("PRAGMA synchronous = FULL");
    this.db.exec("PRAGMA journal_mode = WAL");
    this.db.exec("PRAGMA wal_autocheckpoint = 1000");
    this.db.exec("PRAGMA temp_store = MEMORY");
    // Metadata browsing touches several tables repeatedly; a 32 MiB page cache
    // and a read-only mmap keep 100k-file listings off the disk hot path.
    this.db.exec("PRAGMA cache_size = -16384");
    // No mmap: mapped pages count toward RSS and made 100k listings exceed the
    // 1 GiB memory budget on the 4 GiB reference host.
    this.db.exec("PRAGMA mmap_size = 0");
  }

  private migrate(backupDir: string | undefined, now: () => number): void {
    this.db.exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      checksum TEXT NOT NULL,
      applied_at INTEGER NOT NULL
    ) STRICT`);
    const applied = new Map<number, string>();
    for (const row of this.db.prepare("SELECT version, checksum FROM schema_migrations").all() as { version: number; checksum: string }[]) {
      applied.set(Number(row.version), String(row.checksum));
    }
    const latestApplied = Math.max(0, ...applied.keys());
    if (latestApplied > LATEST_SCHEMA_VERSION) {
      throw new SvError("CORRUPT_METADATA", `database schema version ${latestApplied} is newer than this build (${LATEST_SCHEMA_VERSION})`, {
        hint: "用更新版本的 SemanticVault 打开；旧版本拒绝写入以避免破坏数据。",
      });
    }
    this.statements.clear();
    for (const migration of MIGRATIONS) {
      const checksum = blake3Hex(migration.sql);
      const recorded = applied.get(migration.version);
      if (recorded !== undefined) {
        if (recorded !== checksum) {
          throw new SvError("CORRUPT_METADATA", `schema migration ${migration.version} has been modified; refusing to open`, {
            hint: "数据库可能来自不同发布；请从备份恢复。",
          });
        }
        continue;
      }
      this.backupBeforeMigration(backupDir, migration.version);
      this.db.exec("BEGIN IMMEDIATE");
      try {
        this.db.exec(migration.sql);
        this.db.prepare("INSERT INTO schema_migrations (version, checksum, applied_at) VALUES (?, ?, ?)").run(migration.version, checksum, now());
        this.db.exec("COMMIT");
      } catch (error) {
        this.db.exec("ROLLBACK");
        throw new SvError("CORRUPT_METADATA", `schema migration ${migration.version} (${migration.name}) failed`, { cause: error });
      }
    }
  }

  private backupBeforeMigration(backupDir: string | undefined, version: number): void {
    if (this.dbPath === ":memory:") return;
    if (!fs.existsSync(this.dbPath) || fs.statSync(this.dbPath).size === 0) return;
    if (!backupDir) return;
    fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
    const target = path.join(backupDir, `pre-migration-v${version}.sqlite`);
    this.db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
    fs.copyFileSync(this.dbPath, target);
  }

  /**
   * Runs `fn` inside a single IMMEDIATE transaction.  Nested calls reuse the
   * outer transaction so composite operations stay atomic.
   */
  tx<T>(fn: () => T): T {
    if (this.txDepth > 0) {
      this.txDepth++;
      try {
        return fn();
      } finally {
        this.txDepth--;
      }
    }
    this.db.exec("BEGIN IMMEDIATE");
    this.txDepth = 1;
    try {
      const result = fn();
      crashPoint("db.before-commit");
      this.db.exec("COMMIT");
      crashPoint("db.after-commit");
      return result;
    } catch (error) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        /* transaction may already be rolled back by SQLite on fatal errors */
      }
      throw error;
    } finally {
      this.txDepth = 0;
    }
  }

  exec(sql: string): void {
    this.db.exec(sql);
  }

  /** Prepared statements are expensive; cache them per SQL text. */
  private statement(sql: string): import("node:sqlite").StatementSync {
    let cached = this.statements.get(sql);
    if (!cached) {
      cached = this.db.prepare(sql);
      this.statements.set(sql, cached);
    }
    return cached;
  }

  clearStatementCache(): void {
    this.statements.clear();
  }

  run(sql: string, ...params: (string | number | null | Uint8Array)[]): { changes: number; lastInsertRowid: number } {
    const result = this.statement(sql).run(...params);
    return { changes: Number(result.changes), lastInsertRowid: Number(result.lastInsertRowid) };
  }

  get<T>(sql: string, ...params: (string | number | null | Uint8Array)[]): T | undefined {
    return this.statement(sql).get(...params) as T | undefined;
  }

  all<T>(sql: string, ...params: (string | number | null | Uint8Array)[]): T[] {
    return this.statement(sql).all(...params) as T[];
  }

  /** Consistent snapshot for backups; caller owns the resulting file. */
  vacuumInto(targetPath: string): void {
    fs.mkdirSync(path.dirname(targetPath), { recursive: true, mode: 0o700 });
    const escaped = targetPath.replaceAll("'", "''");
    this.db.exec(`VACUUM INTO '${escaped}'`);
  }

  close(): void {
    this.statements.clear();
    if (this.txDepth > 0) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        /* ignore */
      }
      this.txDepth = 0;
    }
    this.db.close();
  }
}
