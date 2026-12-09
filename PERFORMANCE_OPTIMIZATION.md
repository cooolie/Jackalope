# Jackalope (Windows x64 / TinyInst) 性能优化成果

本文档总结针对 Jackalope 及内嵌 TinyInst 在 Windows x64 持久化模糊测试场景下的全链路性能优化、A/B 基准测试结果与新增配置项。

基线提交：`53777ed` -> 最终提交：`0b6b305`（共 5 个提交）。

---

## 1. 核心收益总览

测试环境与基准 Harness 来自 `D:\gh\local\private_wmf_devlop`，统一采用 `-delivery shmem -persist -loop -generate_unwind -coverage_retry 1`：

| 基准场景 | 说明 | 优化前基线 (`53777ed`) | 优化后 (`0b6b305`) | 提升幅度 |
|---|---|---:|---:|---|
| **`stub_1t`**（空载桩，1 线程） | 放大纯框架与调试器单核开销 | `11,266 /s` | **`26,968 /s`** | **2.39x** |
| **`stub_4t`**（空载桩，4 线程） | 检验多核调度与锁扩展性 | `11,318 /s`（单种子 3 核空转） | **`76,000–97,200 /s`** | **6.7x–8.6x** |
| **`vp9_4t`**（`msvp9dec_store.dll`，4 线程） | 真实视频解码器（千级基本块） | `966 /s` · `5,860` offsets (12s) | 稳定 `800–1,180 /s` · `6,038–6,406` offsets (15–20s)；高频重启 `-iterations 500` 达 **`810.5 /s`** | 吞吐 +16%–23%，高频重启零劣化 |
| **`mpeg_4t`**（`mfmpeg2srcsnk.dll`，4 线程） | 25 种子真实容器解复用器（高方差） | `213 /s` · `7,290` offsets | **`236–301 /s`** · **`7,529–7,557`** offsets | 吞吐 +15%–24%，覆盖稳定提升 |

> **配置层 A/B 结论（零代码改动对比）**：
> - `-delivery shmem` 相对 `-delivery file` 提升 **4.29x**（`2,699/s -> 11,574/s`）。
> - `-clean_target_on_coverage false` 避免每次发现新覆盖重启清空 JIT，相对 `true` 提升 **6.68x**（`32.5/s -> 217/s`）；叠加 `-coverage_retry 1` 累计提升 **7.62x**（`247.5/s`）。

---

## 2. 分阶段优化明细

### 阶段一：基础热路径与多核调度（`552701b`）
- **多核并发借用与快速唤醒**（`fuzzer.h`、`fuzzer.cpp`）：队列为空时允许空闲线程以 `shared_borrow` + 独立临时 `MutatorSampleContext` + `active_workers` 引用计数并发 fuzz 活跃种子，并将 `WAIT` 休眠从 `1000ms` 降至 `5ms`，彻底消除少种子场景下的多核饥饿（`stub_4t` `11.3k/s -> 40.7k/s`）。
- **`Sample` 原地复用 + `XoshiroPRNG`**（`sample.h/.cpp`、`mutator.cpp`、`prng.h/.cpp`）：引入 `capacity`/`EnsureCapacity`/`Assign` 消除每轮变异的堆分配与拷贝；以 `xoshiro256++` + 乘移位无除法区间映射替换 `MTPRNG` + `%`。
- **Windows 调试器减负**（`TinyInst/Windows/debugger.h/.cpp`）：缓存 `tid -> HANDLE` 消除每次上下文读写的 `OpenThread`/`CloseHandle`；常规寄存器读写改用 `CONTEXT_INTEGER | CONTEXT_CONTROL`；修复 `hJob` 句柄泄漏。
- **`LiteCov` 采集与批量 NOP + 扁平覆盖率容器**（`TinyInst/litecov.h/.cpp`、`TinyInst/tinyinst.h/.cpp`、`TinyInst/coverage.h/.cpp`、`TinyInst/arch/x86/x86_litecov.cpp`）：64 位块扫描与稀疏清零；`IgnoreCoverage` 批量合并 `FlushDeferredCommits`；将 `Coverage` 从 `std::list` + `std::set` 重构为排序紧凑 `OffsetSet`（`std::vector<uint64_t>`）；修复 `NopCmpCovInstructions` 提交偏移笔误。
- **缩小 I/O 与网络锁区间**（`fuzzer.cpp`）：`SaveSample` 写盘移出 `output_mutex`，`server->GetUpdates` 移出 `queue_mutex`。

### 阶段二：P0 并发同步与 JIT 优化（`d1398fb`）
- **跨线程增量 `IgnoreCoverage` 广播 + O(1) 全局覆盖率集**（`fuzzer.h/.cpp`）：以按模块 `unordered_set` + `coverage_changelog` / `coverage_epoch` 替代全量 `set_union` 拷贝；工作线程定期增量同步其他线程新增 offsets 批量 NOP，减少多核重复异常与重复验证；统计线程原子读取 `total_fuzzer_offsets`。
- **x64 全局间接跳转表哈希修复 + `-rwx_jit`**（`TinyInst/tinyinst.h/.cpp`、`TinyInst/arch/x86/x86_assembler.cpp`）：`JUMPTABLE_SIZE` 扩至 `0x8000`，x64 目标地址右移 1 位以充分利用全部 8 字节桶位（修正 `+` 与 `&` 优先级）；Windows 默认启用带自动回退 `READEXECUTE` 的 `-rwx_jit`，消除 `CommitCode` 页保护切换。
- **线程本地批量原子计数 + 日志节流**（`fuzzer.h/.cpp`、`main.cpp`）：`total_execs` 独立缓存行对齐并按 64 次批量聚合；新增 `-quiet` 并对 `Fuzzing sample` 输出按线程 1 秒节流；仅在启用确定性变异时开启 `TrackHotOffsets()`。

### 阶段三：P1 自适应调度与状态持久化（`be87f8a`）
- **初始语料中位数标定的自适应种子调度**（`fuzzer.h/.cpp`）：记录初始语料热身实测耗时并取中位数作为无量纲基线 `global_avg_exec_us`（运行期 EMA 追踪）；仅对实际耗时超过基线 1.5x 且连续 16 次无新覆盖的慢种子提前让出线程，并按耗时比 `[0.25, 4.0]` 加权衰减优先级，无任何硬编码毫秒阈值（`mpeg_4t` 提升 **+23.8%**）。
- **锁外 `SaveState` 快照与 `timestat` 兼容扩展**（`fuzzer.cpp`）：短锁拷贝覆盖率快照后锁外写 `state.dat.tmp` 并原子替换；在 `fuzzstat` 哨兵后追加向后兼容的 `timestat` 块，确保 `-in -` resume 启动即恢复样本中位数耗时。
- **默认配置调整**（`main.cpp`、`README.md`）：`-deterministic_mutations` 默认改为 `false`。

### 阶段四：P2 进程内共享内存持久化循环（`eefdf14`）
- **`-fast_loop` 零异常往返执行器**（`TinyInst/Windows/debugger.h/.cpp`）：针对 Win64 `-persist -loop`（非插桩目标、`ms64`、`nargs <= 4`），通过 `CreateFileMapping` + `NtMapViewOfSection` 共享 4KB 控制页并在子进程注入 97 字节 x64 跳板桩。常规无异常迭代完全绕开 `PERSIST_END_EXCEPTION` 与调试器上下文读写（单核 `12.7k/s -> 27.0k/s`，4 核 `47.1k/s -> 81.5k–97.2k/s`）；父进程自旋 256 次后配合 `timeBeginPeriod(1)` 切入 `WaitForDebugEvent(1)` 0% CPU 休眠，遇新覆盖/异常/崩溃仍无缝交由原 `TinyInst`/`LiteCov` 处理。

### 阶段五：P3 共享内存覆盖率缓冲与重启加速（`0b6b305`）
- **Windows 共享内存覆盖率缓冲**（`TinyInst/Windows/debugger.h/.cpp`、`TinyInst/litecov.h/.cpp`）：通过 `RemoteAllocateSharedNear` 将覆盖率缓冲映射至目标模块 ±2GB 邻近区并与父进程共享（先 RW 映射再降 RO），`CollectCoverage` / `ClearRemoteBuffer` 直接在父进程内存原地扫描与清零，消除每次新覆盖的 `ReadProcessMemory` / `WriteProcessMemory`。
- **跨重启 `WinUnwindGenerator` 元数据缓存**（`TinyInst/Windows/winunwind.h/.cpp`）：按模块名与映像大小缓存 RVA 相对的 `.pdata` / `UnwindInfo` / `handlers`，子进程重启时免去数 MB 跨进程 `RemoteRead` 与全量 PE 异常表解析。

### 阶段六：P4–P8 二进制翻译与插桩深度优化（`70c1533`、`bf75aca`、`9d8318e`）
- **双视图共享内存 JIT 代码缓冲**（`TinyInst/Windows/debugger.cpp`、`TinyInst/tinyinst.h/.cpp`）：扩展 `RemoteAllocateSharedNear` 支持可执行共享区（父进程 `PAGE_READWRITE`，子进程 `PAGE_EXECUTE_READ`），`CommitCode` 与 `FlushDeferredCommits` 降为零 `WriteProcessMemory` / 零 `VirtualProtectEx`，同时省去一份本地堆拷贝。
- **直接 `Jcc rel32` + 直接 `CALL rel32` + Fall-through 优先布局**（`TinyInst/arch/x86/x86_assembler.cpp`、`TinyInst/tinyinst.cpp`、`TinyInst/litecov.h`）：`COVTYPE_BB` 下直接生成 6 字节 `0F 8x rel32`；同模块直接 `CALL` 改 5 字节 `E8 rel32` 消除“三明治双跳”；翻译队列换 `std::vector` 并以 `fallthrough_next` 优先内联翻译顺序块，消除大量无条件 `JMP` 并显著压缩代码缓存体积。
- **RIP-relative 零 `xed_encode` 原地修补**（`TinyInst/arch/x86/x86_assembler.cpp`）：校验 4 字节 `disp32` 位置后直接 `memcpy` + 原地覆写偏移，消除双重 `xed_encode`。
- **x64 `ICALL` 零 `pushfq/popfq` 专用跳转表 + `TranslateJmp` 同模块直跳 `E9`**（`TinyInst/tinyinst.cpp`、`TinyInst/arch/x86/x86_assembler.cpp`）：利用 x64 ABI `CALL` 时 `EFLAGS` 易失特性省略慢速微码指令 `pushfq`/`popfq`，并将同模块间接跳转尾跳由 `FF 25` 改为直接 `E9`。
- **Callsite 单态内联缓存（Monomorphic IC）+ 多线程安全 + 跨重启预填充**（`TinyInst/tinyinst.h/.cpp`、`TinyInst/arch/x86/x86_assembler.cpp`）：间接调用/跳转点内联 `cmp rax, [rip+ic_orig]; jne ic_miss; pop rax; jmp rel32`，命中零间接跳转、零哈希查表；首次未命中原地将 `0xCC` 换为 `0x53`（`push rbx`）并保留表项 `populated` 标志防止多线程滞后断点竞态；跨重启缓存原始 `.text` 代码段与热点目标 RVA / Callsite IC，消除重启 `INT3` 风暴。
- **只读 PE IAT 外部 DLL 调用零插桩直通**（`TinyInst/Windows/debugger.h/.cpp`、`TinyInst/tinyinst.h/.cpp`、`TinyInst/arch/x86/x86_assembler.cpp`）：解析只读 PE IAT 表，对指向未插桩外部 DLL 的 `call/jmp [rip+iat]` 直接输出原指令并支持 `return_address` fall-through；同步支持 Callsite IC 缓存 ±2GB 内未插桩外部目标。
- **`FastLoopWait` 自适应自旋阶梯**（`TinyInst/Windows/debugger.cpp`）：4096 次自旋内每 256 次非阻塞轮询 `WaitForDebugEvent(0)`，超限后切入 `1ms` 休眠，消除亚毫秒样本的 1ms 尾延迟。

#### 同机 A/B 对比（`0b6b305` 基线 vs `9d8318e` P4–P8，4 线程，全部 0 崩溃 0 挂起）
| 基准场景 | 时长 | `0b6b305` 基线 | `9d8318e` (P4–P8) | 变化 |
|---|---:|---:|---:|---|
| **`vp9_4t`**（`msvp9dec_store.dll`，`-iterations 10000`） | **180s** | `134,041` execs (`744.7 /s`) · `6,703` offsets · `222` samples | **`174,078` execs (`967.1 /s`)** · **`8,683` offsets** · `248` samples | 吞吐 **+29.9%**，覆盖 **+29.5%** |
| **`vp9_4t_i500`**（`-iterations 500` 高频重启） | 15s | `9,031` execs · `5,818` offsets（峰值 `864 /s`） | **`12,999` execs** · **`6,013` offsets**（峰值 `1,131 /s`） | 吞吐 **+43.9%** |
| **`mpeg_single_4t`**（单 TS 种子控制变量） | 20s | `706` execs · `6,346` offsets · `34` samples | **`847` execs** · **`6,376` offsets** · `45` samples | 吞吐 **+20.0%** |
| **`mpeg_4t`**（25 种子高方差，样本耗时跨度 ~100x） | **180s** | `22,357` execs (`124.2 /s`) · `7,672` offsets | `13,696` execs (`76.1 /s`) · `7,599` offsets | 受 25 种子快/慢样本随机命中主导（单种子实测 **+20.0%**） |

### 阶段七：P9–P10 多态内联缓存、共享分发桩与动态模块入口修补（`a5ea42e` + P10）
- **P9：2-entry 多态内联缓存（PIC）+ 间接 `CALL` 直接 `call rel32` + 共享全局跳转表分发桩**（`TinyInst/tinyinst.h/.cpp`、`TinyInst/assembler.h`、`TinyInst/arch/x86/x86_assembler.h/.cpp`）：
  - 每模块一次性生成共享 `jt_dispatch` / `jt_icall_dispatch` 哈希查表桩，消除每个间接调用点重复生成的 22 字节查表代码。
  - x64 `ICALL` 直接内联 2-entry PIC + `call rel32(target)` + `return_address` fall-through，消除 `call +5; jmp return_address` 双跳并覆盖 VP9/COM 双态调用点，跨重启预填充双槽。
  - `TranslateJmp` 将 `je +5; jmp prev` 改为 `jne prev`（命中零跳转 fall-through），同模块/近距外部目标直接 `jmp rel32`；同模块未翻译的无条件 `jmp rel32` 直接走 `fallthrough_next` 消除 5 字节 `JMP`。
- **P10：基于数据段指针索引的动态模块入口修补（Run-1 实时生效 + 跨重启缓存）**（`TinyInst/Windows/debugger.h/.cpp`、`TinyInst/tinyinst.h/.cpp`）：
  - 定位到 COM/WMF 目标剩余开销主因：外部模块反复经由 `.rdata`/`.data` vtable 调入目标 DLL 触发 `PAGE_NOACCESS` 调试异常（VP9 每次迭代 ~72 次，MPEG 每次迭代 ~560 次）。
  - 模块插桩时按 8 字节对齐扫描非可执行数据段建立 `target_rva -> slot_rvas` 索引（跳过异常处理器，跨重启复用，兼容 P6 原始代码段缓存）；Run-1 首次触发 `TryExecuteInstrumented` 即校验并原地修补对应槽位为翻译地址，将稳态入口异常削减 **98.6%–99.6%**（Windows x64 默认启用 `-patch_module_entries data`，可通过 `-patch_module_entries off` 关闭）。

#### 同机 A/B 对比（`0b6b305` 基线 vs `9d8318e` P4–P8 vs P9–P10，4 线程，全部 0 崩溃 0 挂起）
| 基准场景 | 时长 | `0b6b305` 基线 | `9d8318e` (P4–P8) | **P9–P10** | 相对 `0b6b305` |
|---|---:|---:|---:|---:|---|
| **`vp9_4t`**（`msvp9dec_store.dll`，`-iterations 10000`） | **180s** | `134,041` execs (`744.7 /s`) · `6,703` offsets · `222` samples | `174,078` execs (`967.1 /s`) · `8,683` offsets · `248` samples | **`327,211` execs (`1,817.8 /s`，峰值 `2,768 /s`)** · **`9,473` offsets** · `346` samples | 吞吐 **+144.1% (2.44x)**，覆盖 **+41.3%** |
| **`vp9_4t_i500`**（`-iterations 500` 高频重启） | 15s | `9,031` execs（峰值 `864 /s`） | `12,999` execs（峰值 `1,131 /s`） | **`20,083` execs**（峰值 **`1,939 /s`**） | 吞吐 **+122.4% (2.22x)** |
| **`mpeg_single_4t`**（单 TS 种子 `--demux-only`） | 20s | — | `3,876` execs（P9，`6,476` offsets） | **`27,634` execs**（峰值 **`2,011 /s`**，`6,643` offsets） | 较 P9 **+612.9% (7.13x)** |
| **`litecov` 固定单种子 VP9**（1000 iters 单线程） | 无变异 | — | `192.2 /s`（P9，`5.202s`） | **`287.8 /s`（`3.475s`，原生 `411.9 /s`）** | 达原生速度 **69.9%** |
| **`litecov` 固定单种子 MPEG**（500 iters 单线程） | 无变异 | — | `26.4 /s`（P9，`18.962s`） | **`59.2 /s`（`8.453s`，原生 `62.9 /s`）** | 达原生速度 **94.1%** |

### 阶段八：P11–P15 事件驱动双路唤醒、外部 IAT / `.didat` 延迟加载修补与主循环零冗余开销
- **P11：`FastLoopWait` 事件驱动双路唤醒 + 自适应自旋**（`TinyInst/Windows/debugger.h/.cpp`）：
  - 在 `FastLoopControl` 新增 `debugger_waiting` 标志与跨进程 `done_event`（`DuplicateHandle`），子进程 stub 以 `xchg` 全屏障发布 `state = 2` 并仅在 `debugger_waiting != 0` 时调用 `SetEvent`；父进程结合 `ntdll!DbgUiGetThreadDebugObject()` 调用 `WaitForMultipleObjects` 消除 1ms `WaitForDebugEvent(1)` 轮询量化延迟，事件密集迭代自动收窄自旋窗口，同时修复 `timer_init` 线程安全问题。
- **P12：`LiteCov` 按页前缀保护与 O(1) 无覆盖快返**（`TinyInst/litecov.h/.cpp`）：
  - 追踪 `writable_size`，仅对实际已分配前缀 `[0, AlignUp(coverage_buffer_next, 4096))` 做 `RemoteProtect`，避免整块 `module->code_size` 页表变更与 TLB shootdown；新增 `any_remote_coverage` / `any_collected_coverage` 实现 O(1) 无覆盖快返，SHM 采集路径 8 字节整字清零。
- **P13：Jackalope 主循环零冗余拷贝与缩锁**（`sample.h/.cpp`、`fuzzer.h/.cpp`）：
  - 新增 `Sample::AssignBytes()` 消除每轮变异拷贝 `std::string filename`；`filtered_sample` / `initial_coverage` 下沉到 `ThreadContext` 复用容量；`coverage_changelog` 改为 `std::deque`，`SyncThreadCoverage` 锁内仅收集指针、出锁后合并。
- **P14：MSVC Release `/LTCG` 跨静态库链接期优化**（`CMakeLists.txt`、`TinyInst/CMakeLists.txt`）：
  - 为 Release 配置开启 `/O2 /Oi /Ot /GL` + `/LTCG`，消除 `fuzzerlib` 与 `tinyinst` 跨库边界内联障碍，并清理重复源列表。
- **P15：外部已加载模块只读 IAT 与 `.didat` 延迟加载 IAT 动态修补**（`TinyInst/Windows/debugger.h/.cpp`、`TinyInst/tinyinst.h/.cpp`）：
  - 在 `-patch_module_entries data` 下同步索引外部已加载模块（如 `gdi_harness.exe`、`GDI32.dll`）的只读 IAT 及 `.didat` 延迟加载 IAT 槽位，于 Run-1 首次触发 `TryExecuteInstrumented` 及跨重启 `PatchModuleEntries` 时原地修补为翻译地址，彻底消除 `GDI32.dll -> gdi32full.dll` 的延迟加载跨模块 `PAGE_NOACCESS` 异常风暴。

#### 同机 A/B 对比（`ba76cac` 基线 vs **P11–P15**，含 `gdifuzz` 基准，全部 0 崩溃）
| 基准场景 | 说明 | 基线 (`ba76cac`) | **P11–P15** | 提升幅度 |
|---|---|---:|---:|---|
| **`gdifuzz -resume`**（`-metafile_crossover_pct 35 -resume`，1 线程，90s） | 真实 `run_gdi_fuzz.bat` 语料副本（`gdiplus.dll` + `gdi32full.dll`） | `+3,335` execs (`37.1 /s`) · `1` hang | **`+6,965` execs (`77.4 /s`)** · `0` hangs | 吞吐 **+108.8% (2.09x)** |
| **`litecov_gdi`**（固定单种子 `sample_00000`，1 线程，300 iters） | 零方差纯引擎吞吐（`gdiplus.dll` + `gdi32full.dll`） | `4.164s` (`72.0 /s`) · `422` 入口异常/次 | **`1.831s` (`163.8 /s`)** · `195` 入口异常/次 | 吞吐 **+127.5% (2.28x)** |
| **`litecov_vp9`**（固定单种子 `01_vp9_8bit.ivf`，1 线程，1000 iters） | 零方差纯引擎吞吐（`msvp9dec_store.dll`） | `2.586s` (`386.6 /s`) | **`2.027s` (`493.4 /s`)** | 吞吐 **+27.6%** |
| **`gdi_single_4t`**（单种子 `sample_00000`，4 线程，30s） | 多线程 fuzzing 吞吐与覆盖 | `12,226` execs (`407 /s`) · `11,295` offsets · `148` samples | **`13,102` execs (`422 /s`)** · **`11,998` offsets** · **`197` samples** | 吞吐 +3.7%，样本 **+33.1%** |
| **`vp9_single_4t`**（单种子 `01_vp9_8bit.ivf`，4 线程，30s） | 多线程 fuzzing 吞吐与覆盖 | `48,087` execs (`1,602 /s`) · `6,383` offsets · `172` samples | `47,535` execs (`1,584 /s`) · **`6,591` offsets** · **`198` samples** | 覆盖 **+208 offsets**，样本 **+15.1%** |
| **`test_4t`**（空载桩，4 线程，15s） | 极快目标（<50µs）回归校验 | `1,376,150` execs (`91,743 /s`) | `1,335,408` execs (`89,027 /s`) | 基本持平（-2.9%） |

### 阶段九：P16–P17 冷热分离 PIC、XOR 跳转表哈希、动态 DLL 增量 IAT 与 SHM 零拷贝原地变异
- **P16a：间接调用 2-entry PIC 冷热分离**（`TinyInst/tinyinst.h/.cpp`、`TinyInst/arch/x86/x86_assembler.cpp`）：
  - 在 JIT 缓冲区尾部新增 `AllocateColdCode()` 冷区分配器；`InstrumentGlobalIndirectCallDirect` 将 slot-1 检查、`ic_miss` 桩及 `ic_orig_slot[0..1]` 数据移至 72B 冷块，热路径缩减至 ~23B 且 slot-0 命中后直接 fall-through 到 `return_address`（零跳转、无数据污染 L1 I-Cache）。
- **P16b：全局跳转表 XOR 混合哈希**（`TinyInst/arch/x86/x86_assembler.cpp`、`TinyInst/tinyinst.cpp`）：
  - 将 x64 全局跳转表哈希由 `(addr >> 4) & mask` 改为 `((addr ^ (addr >> 12)) & (JUMPTABLE_SIZE - 1)) * 8`，消除 `switch` 跳转表相邻 case 碰撞并充分利用 32K 桶位。
- **P16c：运行期动态加载 DLL 增量 IAT/`.didat` 索引**（`TinyInst/Windows/debugger.h/.cpp`、`TinyInst/tinyinst.cpp`）：
  - 在 `TinyInst::OnModuleLoaded` 中为动态加载的外部 DLL 增量扫描 IAT 与 `.didat` 延迟加载表，并立即修补已命中入口。
- **P17：SHM 零拷贝原地变异**（`sample.h/.cpp`、`sampledelivery.h/.cpp`、`fuzzer.cpp`）：
  - 为 `Sample` 新增 `external_buffer` / `AttachExternalBuffer` / `DetachExternalBuffer`；SHM 模式下 `FuzzJob` 直接在 `shm + 4` 上就地 `AssignBytes` + 变异，`SHMSampleDelivery::DeliverSample` 检测同地址跳过 `memcpy`，在 `MinimizeSample` 入口自动 `DetachExternalBuffer` 保证安全。

#### 同机验证对比（`ba76cac` 基线 vs **P16–P17**，全部 0 崩溃 0 挂起）
| 基准场景 | 基线 (`ba76cac`) | **P16–P17** | 提升幅度 |
|---|---:|---:|---|
| **`test_4t` 256KB 大样本**（4 线程，15s） | `182,534` execs (`12,168 /s`) | **`320,020` execs (`21,334 /s`)** | 吞吐 **+75.3% (1.75x)** |
| **`vp9_single_4t`**（单种子，4 线程，30s，含最小化） | `48,087` execs (`1,602 /s`) · `6,383` offsets | **`103,669` execs (`3,455 /s`)** · **`8,644` offsets** | 吞吐 **+115.7% (2.16x)** |
| **`gdi_single_4t`**（单种子，4 线程，30s） | `12,226` execs (`407 /s`) | **`17,012` execs (`531 /s`)** | 吞吐 **+30.5%** |
| **`litecov_vp9`**（固定单种子，1 线程，1000 iters） | `2.586s` (`386.6 /s`) | **`1.952s` (`512.4 /s`)** | 吞吐 **+32.5%** |
| **`litecov_gdi`**（固定单种子，1 线程，300 iters） | `4.164s` (`72.0 /s`) | **`1.919s` (`156.4 /s`)** | 吞吐 **+117.2% (2.17x)** |

### 阶段十：P18–P20 扁平 `basic_blocks`、冷区 4-entry PIC 与产出率感知调度（含 Warbird/SMC 修复）
- **P18：`FlatU32Map` 开放寻址扁平哈希表**（`TinyInst/tinyinst.h`）：
  - 替换 `ModuleInfo::basic_blocks`（原 `std::unordered_map<uint32_t, uint32_t>`），消除 JIT 翻译与高频重启时的节点堆分配与指针追逐，`clear()` 保留容量跨重启复用。
- **P19：冷区 4-entry 多态内联缓存（PIC）**（`TinyInst/tinyinst.h/.cpp`、`TinyInst/arch/x86/x86_assembler.cpp`）：
  - 热路径保持 ~23B 不变，冷区扩展至 128B（支持 4 槽 `call rel32` 保真 RSB，并跨重启预填充最多 4 个目标），进一步减少 VP9/COM 多态间接调用的 RSB 污染与全局查表回退。
- **P20：产出率感知自适应调度**（`fuzzer.cpp`）：
  - `AdjustSamplePriority` 结合 `num_newcoverage / (num_runs + 32)` 动态调节优先级衰减（高产种子最多 0.5x 衰减，长期零产种子 1.35x 加速轮转），不改变 `state.dat` 格式、100% 兼容 `-resume`。
- **Warbird / SMC 延迟重翻译修复**（`TinyInst/arch/x86/x86_assembler.cpp`、`TinyInst/tinyinst.h/.cpp`）：
  - x64 下拒绝非规范 `moffs64` 与 `RING0` 特权指令，命中断点时 `RemoteRead` 对比实时内存，确认运行时解密后刷新快照、重翻译并原地修补 `jmp rel32`，消除 `wmvdecod.dll` 5/5 误报崩溃（降至 0/5）且零性能回退。

#### 最终全链路对比（`ba76cac` 基线 vs **P11–P20 终版**，全部 0 崩溃）
| 基准场景 | 基线 (`ba76cac`) | **P11–P20 终版** | 提升幅度 |
|---|---:|---:|---|
| **`run_gdi_fuzz.bat -metafile_crossover_pct 35 -resume`**（90s，1 线程） | `+3,335` execs (`37.1 /s`) · `+1` offset | **`+10,184` execs (`113.2 /s`)** · **`+117` offsets** · `+7` samples | 吞吐 **+205.4% (3.05x)** |
| **`vp9_4t_i500`**（高频重启 `-iterations 500`，4 线程，20s） | `27,644` execs (`1,382 /s`) · `5,958` offsets | **`47,242` execs (`2,362 /s`)** · **`7,986` offsets** | 吞吐 **+70.9% (1.71x)**，覆盖 **+34.0%** |
| **`litecov_gdi`**（固定单种子 `sample_00000`，1 线程，300 iters） | `4.164s` (`72.0 /s`) | **`1.825s` (`164.4 /s`)** | 吞吐 **+128.3% (2.28x)** |
| **`litecov_vp9`**（固定单种子 `01_vp9_8bit.ivf`，1 线程，1000 iters） | `2.586s` (`386.6 /s`) | **`1.998s` (`500.6 /s`)** | 吞吐 **+29.5%** |
| **`test_4t` 256KB 大样本**（4 线程，15s） | `182,534` execs (`12,168 /s`) | **`320,020` execs (`21,334 /s`)** | 吞吐 **+75.3% (1.75x)** |

---

## 3. 新增与变更的命令行选项

| 选项 | 默认值 | 说明 |
|---|---|---|
| `-fast_loop` | `true`（Win64） | 启用进程内共享内存持久化循环；设为 `false` 回退经典 `PERSIST_END_EXCEPTION` 模式 |
| `-rwx_jit` | `true`（Windows） | JIT 翻译页优先申请 `PAGE_EXECUTE_READWRITE`（失败自动回退 `READEXECUTE`） |
| `-patch_module_entries` | `data`（Win64，原 `off`） | 动态修补 `.rdata`/`.data` 中指向已翻译入口的指针槽（COM vtable 等），消除跨模块 `PAGE_NOACCESS` 异常 |
| `-adaptive_sched` | `true` | 启用基于语料中位数耗时的自适应种子调度与慢种子早退 |
| `-deterministic_mutations` | `false`（原 `true`） | 关闭时自动跳过 `TrackHotOffsets()` 与 `SampleTrie` 构建 |
| `-quiet` | `false` | 关闭 `Fuzzing sample` 进度日志（默认已按线程 1 秒节流） |

---

## 4. 推荐运行配置（Windows x64 持久化目标）

```powershell
fuzzer.exe `
  -in <seeds_dir> -out <out_dir> `
  -nthreads 4 -iterations 10000 -iterations_per_round 200 `
  -coverage_retry 1 -clean_target_on_coverage false `
  -delivery shmem -persist -loop -generate_unwind `
  -target_module <harness.exe> -target_method fuzz_target -nargs 1 `
  -instrument_module <target.dll> `
  -- <harness.exe> --shmem @@
```
