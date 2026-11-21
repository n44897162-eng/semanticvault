# Argon2id 解锁基准与默认参数依据

- 测量日期：2026-11-22 03:26 CST
- 被测实现：`@noble/hashes` 2.4.0 的 `argon2id`（Node v24.22.3，纯 JS）
- 关联：`core/crypto/keys.ts` 的 `DEFAULT_ARGON2_PARAMS` 与 `KDF_BOUNDS`；威胁模型 T7

> 本文所有数字都是**本机实测**，不是估算。不同 CPU 会得到不同结果；不要把他机数字当作性能承诺。

## 1. 环境

| 项 | 值 |
| --- | --- |
| CPU | Intel(R) Xeon(R) Platinum 8255C @ 2.50GHz，4 vCPU |
| 内存 | 3.6 GiB total（含 swap 6.0 GiB），测量时 available ≈1.7 GiB |
| OS | Linux（容器） |
| Node | v24.22.3 |
| 库 | `@noble/hashes` 2.4.0 |
| 并行度 | **串行执行**，同一时刻只有一个 Argon2 实例（遵守 4 GB 机器约束） |

## 2. 命令（可复制）

在仓库根目录执行（依赖从本地 `node_modules` 解析）：

```bash
cd /root/dsh/semanticvault
node --input-type=module -e '
import { argon2id } from "@noble/hashes/argon2.js";
import { performance } from "node:perf_hooks";
const pass = new TextEncoder().encode("correct horse battery staple");
const salt = new Uint8Array(16).fill(7);
for (const c of [{ m: 64*1024, t: 3, p: 1 }, { m: 32*1024, t: 3, p: 1 }]) {
  const times = [];
  for (let i = 0; i < 3; i++) {
    const t0 = performance.now();
    const out = argon2id(pass, salt, { m: c.m, t: c.t, p: c.p, dkLen: 32 });
    const ms = performance.now() - t0;
    if (out.length !== 32) throw new Error("bad output");
    times.push(ms);
    console.log(`m=${c.m}KiB t=${c.t} p=${c.p} run${i+1}: ${ms.toFixed(1)} ms`);
  }
  const s = [...times].sort((a,b)=>a-b);
  console.log(`=> m=${c.m}KiB median: ${s[1].toFixed(1)} ms (min ${s[0].toFixed(1)}, max ${s[2].toFixed(1)})`);
}
'
```

## 3. 结果

### 3.1 64 MiB / t=3 / p=1（生产默认）

```text
run1: 1528.9 ms
run2: 1503.7 ms
run3: 1505.0 ms
中位数：1505.0 ms   （min 1503.7，max 1528.9）
```

### 3.2 32 MiB / t=3 / p=1（对照）

```text
run1: 747.9 ms
run2: 751.5 ms
run3: 748.6 ms
中位数：748.6 ms   （min 747.9，max 751.5）
```

### 3.3 汇总

| 参数 | 中位解锁时间 | 相对成本 | 内存 | 用途 |
| --- | --- | --- | --- | --- |
| m=64 MiB, t=3, p=1 | **1505 ms** | 1.00× | 64 MiB | **生产默认** |
| m=32 MiB, t=3, p=1 | **749 ms** | 0.50× | 32 MiB | 低内存设备备选 |
| m=8 MiB, t=1, p=1 | 未测 | ~0.04× | 8 MiB | **仅测试**使用（`TEST_KDF`） |

> 8 MiB/t=1 只出现在单元/集成测试里以缩短运行时间，**不得**用于真实 Vault；`KDF_BOUNDS` 虽允许下限 8 MiB，但 CLI 不会用它创建真实 Vault。

## 4. 默认参数依据

`DEFAULT_ARGON2_PARAMS = { algo: "argon2id", m_cost_kib: 64*1024, t_cost: 3, p_cost: 1 }`：

1. **内存优先**：Argon2id 的抗 GPU/ASIC 能力主要来自内存成本。64 MiB 使并行攻击的显存/带宽成本显著上升，而 1.5 s 的解锁延迟对"每次打开 Vault 一次"的交互可接受。
2. **与既有代码注释一致**：`keys.ts` 的注释写明"64 MiB keeps unlock under ~1.5 s on the reference laptop"；本机实测 1505 ms，与该口径吻合。**注意**：这里的"reference laptop"没有独立可查的硬件记录，本表给出的 Xeon 8255C 数字才是可复现证据。
3. **t=3 而非更高**：更高的 `t` 线性增加时间但不增加内存；在 4 GB 设备上内存才是稀缺资源。3 次迭代是 OWASP 推荐区间内的常见折中。
4. **p=1**：移动端/低核设备上并行度过高会加剧内存峰值与调度抖动；串行参数更可预测。
5. **参数随 key file 存储**：每个 Vault 的 `vault.key` 记录自己的 `m/t/p/salt`，因此未来提高默认值不会让旧 Vault 无法解锁；解锁永远使用文件里的参数。
6. **上界保护**：`KDF_BOUNDS` 限制 `m ∈ [8 MiB, 1 GiB]`、`t ∈ [1,16]`、`p ∈ [1,8]`，防止恶意 key file 用小内存（弱化）或超大内存（DoS）参数。超界报 `UNSUPPORTED_OPERATION`。

## 5. 解释与限制

- **这是单次 KDF 的墙钟时间**，不含读取 key file、IO 与进程启动；CLI 端到端 `init`/首次打开会略高。
- 纯 JS 实现比原生 Argon2（如 libargon2）慢，但内存成本是攻击者的主要门槛；迁移到 Rust 后同一参数会更快，届时应**提高** `m` 而不是降低安全性。
- 本机只有 4 vCPU / 3.6 GiB，测量时 available 约 1.7 GiB；64 MiB 单实例不会造成压力，但**不要**并行跑多个基准。
- 没有测 1 GiB 参数（会超出本机安全余量），也没有测移动设备（**NOT_RUN**）。
- 没有做 GPU 攻击成本估算；不要把 1.5 s 解读为"安全强度 1.5 s"。

## 6. 建议

| 场景 | 建议 |
| --- | --- |
| 桌面/服务器（本机） | 保持 64 MiB / t=3 / p=1 |
| 低内存 Android（<2 GB 可用） | 32 MiB / t=3 / p=1（需实测；当前 NOT_RUN） |
| 归档/冷 Vault | 可提高到 256 MiB / t=4，但必须在目标设备上重测解锁时间 |
| 测试 | 8 MiB / t=1，仅限临时 Vault |

任何默认值变更都必须：更新本文、在目标设备上重测、保留旧 Vault 的解锁能力（参数在 key file 中），并在 CHANGELOG/BUGLOG 中记录理由。