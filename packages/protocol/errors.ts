// Unified error taxonomy (task book §10.2).  Every user-visible failure carries
// a code, a next-step hint and a retryability flag; the UI must never collapse
// these into a generic "sync failed".

export const ERROR_CODES = [
  "VAULT_LOCKED",
  "DEVICE_REVOKED",
  "PERMISSION_DENIED",
  "NOT_FOUND",
  "REMOTE_ONLY",
  "ALREADY_EXISTS",
  "NAME_CONFLICT",
  "CONTENT_CONFLICT",
  "STALE_VERSION",
  "HASH_MISMATCH",
  "MAC_VERIFICATION_FAILED",
  "DISK_FULL",
  "QUOTA_EXCEEDED",
  "NETWORK_UNAVAILABLE",
  "SYNC_PAUSED",
  "DEPENDENCY_MISSING",
  "UNSUPPORTED_OPERATION",
  "CORRUPT_METADATA",
  "OUTCOME_UNKNOWN",
] as const;

export type ErrorCode = (typeof ERROR_CODES)[number];

const RETRYABLE: ReadonlySet<ErrorCode> = new Set<ErrorCode>([
  "NETWORK_UNAVAILABLE",
  "OUTCOME_UNKNOWN",
  "DEPENDENCY_MISSING",
  "QUOTA_EXCEEDED",
]);

export interface SvErrorInit {
  /** Actionable next step shown to the user, in their language. */
  hint?: string;
  retryable?: boolean;
  details?: Readonly<Record<string, string | number | boolean>>;
  cause?: unknown;
}

export class SvError extends Error {
  override name = "SvError";
  readonly code: ErrorCode;
  readonly hint: string;
  readonly retryable: boolean;
  readonly details: Readonly<Record<string, string | number | boolean>>;

  constructor(code: ErrorCode, message: string, init: SvErrorInit = {}) {
    super(message, init.cause === undefined ? undefined : { cause: init.cause });
    this.code = code;
    this.hint = init.hint ?? defaultHint(code);
    this.retryable = init.retryable ?? RETRYABLE.has(code);
    this.details = init.details ?? {};
  }

  toJSON(): { code: ErrorCode; message: string; hint: string; retryable: boolean; details: Record<string, string | number | boolean> } {
    return {
      code: this.code,
      message: this.message,
      hint: this.hint,
      retryable: this.retryable,
      details: { ...this.details },
    };
  }
}

export function defaultHint(code: ErrorCode): string {
  switch (code) {
    case "VAULT_LOCKED":
      return "解锁 Vault 后重试（口令错误时 Vault 保持锁定）。";
    case "DEVICE_REVOKED":
      return "该设备已被撤销，请在设备中心重新配对。";
    case "PERMISSION_DENIED":
      return "检查该文件/目录的授权范围，或改用“导出副本”。";
    case "NOT_FOUND":
      return "刷新后重试；若条目已删除，可在版本历史或回收站中查找。";
    case "REMOTE_ONLY":
      return "该文件仅存在于远端：连接网络并下载，或先固定缓存。";
    case "ALREADY_EXISTS":
      return "目标已存在；请换一个名称或先移动/删除现有条目。";
    case "NAME_CONFLICT":
      return "路径已被占用；保留双方（自动生成冲突名）或手动选择。";
    case "CONTENT_CONFLICT":
      return "打开冲突中心，选择保留版本或全部保留。";
    case "STALE_VERSION":
      return "基于旧版本继续写入会被拒绝；请先获取最新版本并合并。";
    case "HASH_MISMATCH":
      return "内容校验失败，该对象未被采用；请重新下载或重新导入。";
    case "MAC_VERIFICATION_FAILED":
      return "密文认证失败，可能被篡改或密钥不匹配；拒绝写入并重新同步。";
    case "DISK_FULL":
      return "释放磁盘空间或清理未固定缓存后重试；不会自动删除用户文件。";
    case "QUOTA_EXCEEDED":
      return "中继配额或存储上限已满；清理配额或稍后重试。";
    case "NETWORK_UNAVAILABLE":
      return "当前离线：操作已保存在本机，网络恢复后会自动继续。";
    case "SYNC_PAUSED":
      return "同步已暂停；在同步中心恢复后继续。";
    case "DEPENDENCY_MISSING":
      return "缺少前置对象或操作；稍后重试，必要时运行完整性检查。";
    case "UNSUPPORTED_OPERATION":
      return "该操作在当前平台/格式不受支持；请改用受支持的方式。";
    case "CORRUPT_METADATA":
      return "元数据损坏：请从备份恢复或运行维护工具，勿继续写入。";
    case "OUTCOME_UNKNOWN":
      return "结果未知（超时/断线）；重试前会先查询对象是否存在，不会重复产生副作用。";
  }
}

export function isSvError(value: unknown): value is SvError {
  return value instanceof SvError;
}

export function toSvError(value: unknown, fallback: ErrorCode = "OUTCOME_UNKNOWN"): SvError {
  if (isSvError(value)) return value;
  if (value instanceof Error) return new SvError(fallback, value.message, { cause: value });
  return new SvError(fallback, String(value));
}
