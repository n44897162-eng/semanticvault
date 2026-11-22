// Independent reference model for the model-based sync tests.
//
// It is written from the specification, not from the production SQL: it takes
// the relay's signed operation log in server order and reduces it into the
// expected materialized view.  Divergence between this model and a real vault
// is a bug in one of them.

import { conflictId } from "../../core/crdt/conflicts.ts";
import type { VaultOp } from "../../core/crdt/ops.ts";
import { pathKey } from "../../core/model/path.ts";

export interface RefVersion {
  readonly versionId: string;
  readonly contentBlake3: string;
  readonly size: number;
  readonly parents: readonly string[];
  readonly hlc: string;
}

export interface RefFile {
  versions: Map<string, RefVersion>;
  deleted: boolean;
  regs: Map<string, Map<string, { path: string; hlc: string; opId: string }>>; // pathKey -> fileId -> reg
  removes: Map<string, Map<string, string>>; // pathKey -> fileId -> hlc
  tags: Map<string, { adds: Set<string>; removed: Set<string> }>;
  note: { text: string; opId: string } | null;
  selection: string | null;
  resolvedConflicts: Set<string>;
}

export interface ReferenceOperation {
  readonly op: VaultOp;
  readonly opId: string;
  readonly hlc: string;
}

export class ReferenceModel {
  readonly files = new Map<string, RefFile>();

  private file(fileId: string): RefFile {
    let entry = this.files.get(fileId);
    if (!entry) {
      entry = {
        versions: new Map(),
        deleted: false,
        regs: new Map(),
        removes: new Map(),
        tags: new Map(),
        note: null,
        selection: null,
        resolvedConflicts: new Set(),
      };
      this.files.set(fileId, entry);
    }
    return entry;
  }

  apply(entry: ReferenceOperation): void {
    const { op, opId, hlc } = entry;
    switch (op.kind) {
      case "file.create": {
        this.file(op.file_id);
        this.register(op.file_id, op.path, hlc, opId);
        return;
      }
      case "directory.create":
      case "directory.remove":
      case "device.add":
      case "device.revoke":
        return;
      case "version.put": {
        const file = this.file(op.file_id);
        file.versions.set(op.version_id, {
          versionId: op.version_id,
          contentBlake3: op.content_blake3,
          size: op.size,
          parents: op.parent_ids,
          hlc,
        });
        return;
      }
      case "path.register": {
        const file = this.file(op.file_id);
        this.register(op.file_id, op.path, hlc, opId);
        void file;
        return;
      }
      case "path.remove": {
        const key = pathKey(op.path);
        const file = this.file(op.file_id);
        const bucket = file.removes.get(key) ?? new Map<string, string>();
        bucket.set(op.file_id, hlc);
        file.removes.set(key, bucket);
        return;
      }
      case "file.delete": {
        this.file(op.file_id).deleted = true;
        return;
      }
      case "file.restore": {
        this.file(op.file_id).deleted = false;
        if (op.path !== undefined) this.register(op.file_id, op.path, hlc, `${opId}#restore`);
        return;
      }
      case "version.select": {
        this.file(op.file_id).selection = op.version_id;
        return;
      }
      case "tag.add":
      case "tag.remove": {
        const file = this.file(op.file_id);
        const set = file.tags.get(op.tag) ?? { adds: new Set<string>(), removed: new Set<string>() };
        if (op.kind === "tag.add") set.adds.add(opId);
        else for (const observed of op.observed) set.removed.add(observed);
        file.tags.set(op.tag, set);
        return;
      }
      case "note.set": {
        this.file(op.file_id).note = { text: op.text, opId };
        return;
      }
      case "relation.add":
      case "relation.remove":
        return;
      case "conflict.resolve": {
        for (const file of this.files.values()) {
          file.resolvedConflicts.add(op.conflict_id);
        }
        return;
      }
    }
  }

  private register(fileId: string, path: string, hlc: string, opId: string): void {
    const key = pathKey(path);
    const file = this.file(fileId);
    const bucket = file.regs.get(key) ?? new Map<string, { path: string; hlc: string; opId: string }>();
    const existing = bucket.get(fileId);
    if (!existing || compareHlcStrings(hlc, existing.hlc) > 0) bucket.set(fileId, { path, hlc, opId });
    file.regs.set(key, bucket);
  }

  activeRegistrations(key: string): { fileId: string; path: string; hlc: string; opId: string }[] {
    const out: { fileId: string; path: string; hlc: string; opId: string }[] = [];
    for (const [fileId, file] of this.files) {
      const registration = file.regs.get(key)?.get(fileId);
      if (!registration) continue;
      const removed = file.removes.get(key)?.get(fileId);
      if (removed !== undefined && removed >= registration.hlc) continue;
      out.push({ fileId, ...registration });
    }
    return out.sort((a, b) => compareHlcStrings(b.hlc, a.hlc) || (a.opId < b.opId ? -1 : a.opId > b.opId ? 1 : 0));
  }

  activePathSet(): { pathKey: string; fileId: string; hlc: string }[] {
    const keys = new Set<string>();
    for (const file of this.files.values()) for (const key of file.regs.keys()) keys.add(key);
    const out: { pathKey: string; fileId: string; hlc: string }[] = [];
    for (const key of keys) for (const reg of this.activeRegistrations(key)) out.push({ pathKey: key, fileId: reg.fileId, hlc: reg.hlc });
    return out.sort((a, b) => (a.pathKey + a.fileId).localeCompare(b.pathKey + b.fileId));
  }

  heads(fileId: string): string[] {
    const file = this.files.get(fileId);
    if (!file) return [];
    const parents = new Set<string>();
    for (const version of file.versions.values()) for (const parent of version.parents) parents.add(parent);
    return [...file.versions.keys()].filter((id) => !parents.has(id)).sort();
  }

  isAncestor(fileId: string, ancestor: string, descendant: string): boolean {
    if (ancestor === descendant) return true;
    const file = this.files.get(fileId);
    if (!file) return false;
    const stack = [descendant];
    const seen = new Set<string>();
    while (stack.length > 0) {
      const current = stack.pop()!;
      if (seen.has(current)) continue;
      seen.add(current);
      const version = file.versions.get(current);
      if (!version) continue;
      for (const parent of version.parents) {
        if (parent === ancestor) return true;
        stack.push(parent);
      }
    }
    return false;
  }

  visibleVersion(fileId: string): string | null {
    const file = this.files.get(fileId);
    if (!file) return null;
    if (file.selection && file.versions.has(file.selection)) return file.selection;
    const heads = this.heads(fileId);
    heads.sort((a, b) => compareHlcStrings(file.versions.get(b)!.hlc, file.versions.get(a)!.hlc) || (a < b ? 1 : a > b ? -1 : 0));
    return heads[0] ?? null;
  }

  tagsOf(fileId: string): string[] {
    const file = this.files.get(fileId);
    if (!file) return [];
    const out: string[] = [];
    for (const [tag, sets] of file.tags) {
      if ([...sets.adds].some((id) => !sets.removed.has(id))) out.push(tag);
    }
    return out.sort();
  }

  expectedContentConflicts(): { fileId: string; pair: [string, string] }[] {
    const out: { fileId: string; pair: [string, string] }[] = [];
    for (const [fileId, file] of this.files) {
      const heads = this.heads(fileId).filter((id) => id !== file.selection);
      if (heads.length < 2) continue;
      for (let i = 0; i < heads.length; i++) {
        for (let j = i + 1; j < heads.length; j++) {
          const a = heads[i]!;
          const b = heads[j]!;
          if (this.isAncestor(fileId, a, b) || this.isAncestor(fileId, b, a)) continue;
          if (file.resolvedConflicts.has(conflictId("content", [fileId, a, b]))) continue;
          out.push({ fileId, pair: a < b ? [a, b] : [b, a] });
        }
      }
    }
    return out;
  }
}

export function compareHlcStrings(a: string, b: string): number {
  return a === b ? 0 : a < b ? -1 : 1;
}
