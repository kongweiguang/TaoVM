<!-- @author kongweiguang -->

# P21/9.2 大文件实测（库回环基线，非真实产品验收）

对应 `TaoVM-实施计划.md` 第九章 9.2「大文件：传输 10 GiB 文件时内存不随文件
大小线性增长」。本说明对应 `crates/taovm-transfer-session/tests/p21bulk_perf.rs`；
它是独立手动验收，不修改生产代码、不进入默认测试队列。

**定位（必须遵守）**：本测试只标注为**库回环基线测试**。宿主与来宾都在同一个
worker 进程内的 `127.0.0.1` 回环路径上（无真实 VM、独立宿主/来宾产品进程、Tools
调度或真实网络），测得的是合并后的单进程库数据面峰值。输出中的
`not_product_acceptance` 标记与 `scope` 字段明确这一点；不得据此宣告计划 9.2
「真实宿主机传输 10 GiB 内存不线性增长」的产品验收完成。

## 1. 范围与约束

- 只新增 `crates/taovm-transfer-session/tests/` 下的验收与说明。
- 来宾只读源挂载 → 宿主读写目标挂载，经 `127.0.0.1` 随机端口上的真 TLS：
  - 发送前由现有 `TransferService::begin_send` / `hash_open_file` 流式计算源
    文件 SHA-256；
  - 按现有默认 `16 KiB` 分块经真实 TLS 请求/响应发送，接收端落会话暂存并
    边收边累加 SHA-256，`finish_file` 流式核对摘要并提交；
  - 提交后用 `taovm_transfer::digest_file` 再次流式读取落盘文件，核对长度与
    offer、提交回执、落盘摘要三者一致，并确认目标目录只有预期文件。
- 验收专用 `TransferLimits` 只把 `max_file_bytes` 放大到 10 GiB，其余沿用
  `TransferLimits::default()`；各尺寸走同一流程与配置模板。
- 活动数据会话的请求/响应等待使用协商心跳总期限（验收取协议上限
  `heartbeat_timeout=300s`，即 5 分钟）并跨过 IO 轮询切片；`frame_timeout=10 分钟`
  仅用于握手/首帧等非活动阶段，不能当作活动提交期限。整轮 worker 与父进程另有
  显式总期限；生产默认未改。
- 每个尺寸在单独 worker 子进程中运行，父进程只做空间预检、启动/超时/终止
  子进程、采样与汇总，避免共享进程生命周期峰值。
- 测试代码不使用 `unsafe` FFI（架构门禁只允许生产白名单文件使用 `unsafe`）；
  Win32 内存与磁盘可用空间经 Windows PowerShell 读取。

## 2. 启动指令

在仓库根目录的 PowerShell 7（`pwsh`）执行。正式基线模式未设置
`TAOVM_P21BULK_SIZES`，依次运行 `64 MiB`、`1 GiB`（斜率中间点）与 `10 GiB`：

```powershell
cargo test --offline --locked -j 1 --release -p taovm-transfer-session `
  --test p21bulk_perf -- --ignored --exact p21bulk_large_file_manual_acceptance `
  --nocapture --test-threads=1
```

正式基线模式需要约 `30 GiB + 64 MiB` 空闲空间（保守 3 倍峰值）。它输出
`P21BULK_MODE library_loopback_baseline`、每个尺寸的 `P21BULK_RESULT`、
三档对照 `P21BULK_LIBRARY_LOOPBACK_COMPARISON`，全部通过后只输出
`P21BULK_LIBRARY_LOOPBACK_BASELINE_OK not_product_acceptance`。没有运行
10 GiB 时不得把任何小样本输出当作正式基线或产品验收通过。

小样本冒烟（只进入 `smoke` 模式，不能替代 10 GiB 基线）：

```powershell
$env:TAOVM_P21BULK_SIZES = '1048576'
cargo test --offline --locked -j 1 -p taovm-transfer-session `
  --test p21bulk_perf -- --ignored --exact p21bulk_large_file_manual_acceptance `
  --nocapture --test-threads=1
```

`TAOVM_P21BULK_SIZES` 接受逗号分隔、互不重复的字节数（每个值 `1..=10 GiB`），
例如 `'1048576,4194304'`；smoke 模式输出 `P21BULK_MODE smoke`、每个尺寸的
`P21BULK_RESULT`、多尺寸时的 `P21BULK_SMOKE_COMPARISON`，以及结尾明确的
`P21BULK_SMOKE_ONLY not_10GiB_acceptance`。空值、0、超限或重复尺寸直接失败。
正式模式不接受尺寸覆盖；回到默认只需在不设置该变量的新 PowerShell 会话运行。

纯空间预检测试不写磁盘，可单独窄测：

```powershell
cargo test --offline --locked -j 1 -p taovm-transfer-session `
  --test p21bulk_perf space_preflight_requires_three_copies_and_rejects_insufficient_space
```

不要直接运行 `p21bulk_worker_entry`；它需要父进程 TempDir 根和 stdin 放行信号。
即使绕过驱动直接运行且 stdin 保持打开，入口也会在启动放行期限（60 秒，覆盖
采样器两组尝试最多约 50 秒的握手/回收窗口，且不晚于整轮期限）后明确失败，
不再无界等待。

## 3. 超时、子进程与 PowerShell 兼容

所有子进程都由驱动进程直接管理，stdout/stderr 重定向到本次 TempDir 根内日志
文件，避免管道写满导致父子互相等待；不使用长生命周期管道握手或无限等待：

| 对象 | 期限与处理 |
|---|---|
| PowerShell 空间查询 | 7.x（`pwsh`）优先；无法启动、超时或非零退出均回退 5.1（`powershell.exe`），每次尝试 60 秒、超时 kill 并回收；两者都失败返回合并错误 |
| 采样器 READY | 7.x 优先；每组独立文件组，握手期限 20 秒，失败/提前退出/超时先终止并回收（最多 5 秒），确认回收后才启动 5.1 回退组；同一时间只运行一组，两者都失败返回合并错误 |
| worker 启动放行 | 60 秒（且不超过整轮剩余期限），覆盖两组采样器尝试最多约 50 秒窗口；期限在 stdin 放行前建立，直接运行 worker 也有界 |
| worker 整轮 | `max(120s, ceil(bytes / 2 MiB/s))`，上限 6 小时（10 GiB 约 85 分钟），父进程另加 30 秒宽限 |
| 采样器收尾 | worker 退出后 20 秒；超时 kill 并失败 |
| 活动 P12 请求/响应 | 协商心跳总期限（验收为协议上限 300 秒 = 5 分钟）；跨 IO 轮询切片且慢速滴灌不能延长；超时会话置 Failed/关闭且不可重放 |
| 非活动帧/首帧 | `frame_timeout=10 分钟` 仅用于握手/首帧等非活动阶段，不是活动提交期限 |
| 失败清理 | 先关闭 worker stdin，再对 worker 与采样器做有界 `kill`/`try_wait` 回收确认；只有两者都确认退出/回收才允许 `TempDir::close()`，未确认时保留本轮专属目录并报告路径，绝不清理任何既有目录 |

PowerShell 统一兼容策略：

- **7.x 优先**：所有 PowerShell 调用先试 `pwsh`；失败（含无法启动、非零退出、
  超时、握手失败）才回退 `powershell.exe`，并在两者都失败时报告各自原因，
  不静默降级或误报成功。采样器每次尝试都使用完全独立的 READY/结果/stdout/
  stderr 文件组，不复用旧 READY；上一组必须先确认终止回收成功，才允许启动
  下一组，避免遗留 READY 在其他采样器的基线采样前错误放行 worker，也避免
  两个采样器同时运行。
- **统一 UTF-8 文件输出**：空间查询 JSON、采样 READY、采样 JSON 都通过
  `[System.IO.File]::WriteAllText(..., UTF8Encoding(false))` 显式写 UTF-8 无 BOM
  文件，不依赖 PowerShell 5.1/7 的控制台重定向编码；Rust 只解析这些文件。
- **日志只作诊断**：子进程 stdout/stderr 日志读取会识别 UTF-16 BOM 并对非 UTF-8
  有损解码，不因 5.1 的日志编码让错误上下文为空，也不把日志当成功数据。
- worker 进程内不再启动 PowerShell 子进程；宿主监听/数据线程在 worker 退出时
  由操作系统回收，worker 不对线程做无界 `join`。父进程超时会终止 worker 整个进程。

## 4. 空间预检

驱动在拉起 worker、创建合成文件前执行：

1. 保守按数据量 `3x + 64 MiB` 计算需求（源文件 + 接收暂存 + 硬链接失败时的
   排他复制回退三份同时存在，另留固定余量）；
2. 通过 PowerShell 内联 C# P/Invoke 调用 Win32 `GetDiskFreeSpaceExW` 查询隔离根
   目录所属**真实卷**可用空间，避免 `GetPathRoot` 在目录联接或卷挂载点上查错
   外层盘符；结果由脚本显式写 UTF-8 文件；
3. 可用空间不足立即失败，错误只含所需/可用字节数，不创建合成数据文件；随后
   本次 TempDir 仍走显式清理。

`10 GiB` 正式基线要求约 `30 GiB + 64 MiB` 可用空间。预检不能防止运行期间其他
进程并发占满磁盘；若发生写盘错误，worker 返回失败、驱动尝试终止采样器；仅在
确认 worker 与采样器均已退出/回收后才显式关闭本次 TempDir，清理失败或回收
未确认都会在错误中给出本次隔离根路径。

## 5. 内存采样与增长判定

### 5.1 口径

独立 PowerShell 采样器针对 worker PID 读取 `.NET Process`（底层 Win32
`GetProcessMemoryInfo`）计数器：

| 输出字段 | 来源/含义 |
|---|---|
| `peak_working_set_bytes` | 周期读取 `PeakWorkingSet64` 的最大值，对应 Win32 `PeakWorkingSetSize`（本身是生命周期峰值） |
| `sampled_peak_private_commit_bytes` | 周期读取 `PrivateMemorySize64` 的最大值，对应 `PrivateUsage`；Win32 无独立 PeakPrivate，故为采样上界 |
| `first_working_set_bytes` / `first_private_commit_bytes` | worker 放行前首点基线 |
| `last_working_set_bytes` / `last_private_commit_bytes` | 最后有效样本 |
| `samples` | 有效样本数（首点 + 轮询成功点） |

请求间隔约 20ms（实际受 PowerShell 调度影响通常约 40–50ms）。脚本只有两种结束：
目标正常退出（写结果 JSON 并以 0 退出）或采样异常（stderr 写原因并以非零退出）。
驱动要求采样器退出码 0 且结果 JSON 合法、样本与各峰值为正、峰值不小于首尾值；
部分样本、查询异常或提前退出都会使测试失败，不会当作正常统计。worker 内不启动
自查询 PowerShell 子进程。

### 5.2 对照判定

仅当运行多个不同尺寸（正式默认 64 MiB / 1 GiB / 10 GiB）时生成对照：

- 有效工作集峰值 = `peak_working_set_bytes`；
- 有效私有提交峰值 = `max(sampled_peak_private_commit_bytes, last_private_commit_bytes)`；
- 对排序后的相邻尺寸检查 `64 MiB→1 GiB`、`1 GiB→10 GiB`，三档及以上再检查
  `64 MiB→10 GiB` 首尾总增长；
- 任一对的工作集峰值增长或私有提交峰值增长超过固定 `16 MiB` 容差即失败。

16 MiB 固定容差比原 256 MiB 更严格，配合 1 GiB 中间点与首尾检查，可发现每块/
每次读取的线性累积；只有单尺寸 smoke 时不做增长断言并明确打印非验收标记。

## 6. 隔离目录与清理

- 每次运行由 `tempfile::TempDir` 在系统临时目录新建唯一 `taovm-p21bulk-*` 根；
  worker 校验根是系统临时目录直接子目录、真实目录（拒绝链接/重解析点）且带
  专用前缀，否则拒绝写入。
- 合成源/目标、两端暂存、worker/sampler 日志、采样结果、PowerShell 临时文件
  （TEMP/TMP 指向根内 `ps_temp`）全部位于该根内，不写仓库或用户目录。
- 正常成功或失败且已确认 worker/采样器全部回收时，驱动显式调用
  `TempDir::close()`；清理失败时把本次隔离根路径作为错误上下文返回，不静默吞掉。
- 若子进程回收未确认（`kill`/`try_wait` 未确认退出），驱动阻止 `TempDir` 自动
  清理（`mem::forget`）并保留**本轮专属**隔离根，在错误中输出该路径；不会删除、
  扫描或回收任何既有目录或其他工作成果。
- **没有孤儿扫描/回收逻辑**：测试不扫描系统 TEMP、不按 PID 判断其他目录存活、
  不递归删除任何非本次 TempDir 目录，也不依赖归属标记顺序；子进程回收未确认时
  保留本轮专属目录；进程被硬杀等外部中断留下的目录不在测试自动处理范围，避免
  误删其他工作成果。

## 7. 输出与限制

输出（需 `--nocapture`）：

- `P21BULK_MODE library_loopback_baseline|smoke`
- `P21BULK_RESULT {json}`：每个尺寸一条 `RunReport`，含
  `scope: "library_loopback_worker_process"`、`smoke` 布尔、阶段微秒计时、吞吐、摘要、
  空间预检与采样统计；时间字段包括 `generate_us`、`setup_us`、`hash_us`、
  `offer_us`、`chunk_phase_us`、`finish_us`、`transfer_us`（offer+chunks+finish 总和）、
  `close_us`、`verify_us`、`total_measured_us`，父进程另有 `parent_wall_us` 与
  `preflight_us`；
- `worker.host`：测试侧包装处理器记录的宿主无正文摘要，包括总请求数、
  offer/chunk/finish 次数、最大与最近处理耗时、回复类别/稳定错误码，以及
  `file_finish_seen`、`file_finish_handler_us`、`file_finish_reply_kind`、
  `file_finish_reply_code`、`file_finish_reply_ok`，用于区分客户端等待超时与
  服务端提交失败；
- `worker.target`：目标提交证据，仅含 `target_present`、`target_bytes`、
  `destination_entry_count`、`destination_only_expected_file` 与成功时的
  `verified_digest_hex`，不含路径或正文；
- `P21BULK_FAILURE {json}`：worker 非零退出时父进程输出统一失败报告，合并
  worker 写入隔离根的 `failure.json`（当前阶段、稳定错误码/说明、阶段与总耗时、
  offer/chunks/finish 分段耗时、已发送/期望分块数、宿主诊断快照、失败瞬间的
  目标存在/大小/条目证据）与父进程采样统计或采样错误；不记录正文、路径或凭据；
- 多尺寸：`P21BULK_LIBRARY_LOOPBACK_COMPARISON` 或 `P21BULK_SMOKE_COMPARISON`；
  单尺寸 smoke：`P21BULK_SMOKE single_size_no_growth_assertion`；
- 正式基线全部通过只输出
  `P21BULK_LIBRARY_LOOPBACK_BASELINE_OK not_product_acceptance`；smoke 只有
  `P21BULK_SMOKE_ONLY not_10GiB_acceptance`。

未覆盖/限制：

- 实施者只运行小样本 smoke；**10 GiB 未由实施者执行**，由主控运行正式基线并
  保留完整输出。正式基线含 1 GiB 中间点，总时长与临时空间高于仅两档。
- 仅库回环测试：真实 VM、独立宿主/来宾产品进程、Tools 调度、真实网络与系统
  文件系统、GUI/剪贴板均未覆盖；不能作为计划 9.2 的完整产品验收结论。
- 未清空 OS 文件缓存、未固定 CPU/磁盘状态；时间/吞吐只适合同机同轮对照，
  dev 与 release 速度差异明显。
- 仅支持 Windows 11（PowerShell 与 Win32 计数器）；其他平台明确失败。
- 私有提交峰值为周期采样最大值，不是内核级精确峰值；低熵合成数据仅用于完整
  性/偏移与内存对照，不用于压缩率或真实负载建模。
- 空间预检不防并发占用；进程被硬杀的外部残留不会自动扫描或删除，需由主控
  按本次报错路径人工处理。
- 宿主请求诊断为测试侧包装器采集，不修改生产 transfer-session；失败瞬间的
  目标快照只能反映 worker 报错时状态，宿主后台提交是否在进程退出前完成仍需
  结合服务端回复码、阶段耗时与成功路径落盘证据判断。
