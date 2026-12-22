# Apollo CyberRT v11

[![CyberRT v11 CI](https://github.com/horizain/CyberRT/actions/workflows/ci-v11.yml/badge.svg?branch=v11-dev)](https://github.com/horizain/CyberRT/actions/workflows/ci-v11.yml)

CyberRT v11 基于 Apollo CyberRT v10.0.0 演进，在保持核心 API 兼容的前提下，面向现代机器人实时控制与边缘部署完成了四阶段底层重构：**C++20 / CMake 3.22+**、**Futex + POSIX SHM 死锁自愈**、**`CLOCK_MONOTONIC` + `timerfd` 硬实时定时器**、**无 DDS 边缘模式与零拷贝 `ShmLoanChannel<T>`**、**可插拔原生 Zenoh / iceoryx2 动态传输后端**、**原生 MCAP v0 黑匣子录制**以及 **ROS 2 Jazzy 桥接**。

## 目录
1. [v11 核心升级](#v11-核心升级)
2. [机器人控制对比测试方案](#机器人控制对比测试方案)
3. [基线 vs v11（含 Zenoh / iceoryx2）量化对比结果](#基线-vs-v11含-zenoh--iceoryx2量化对比结果)
   - [S10 · RK3588S 实机对比](#rk3588s-bench)
4. [构建与插件启用指南](#构建与插件启用指南)
5. [常用命令行工具](#常用命令行工具)

---

## v11 核心升级

`v11.0.0` 发布包使用 `libcyber.so.11`、传输插件 ABI 6、`CYBRSHM2` v2 SHM 头部和默认 v4 通知环。从旧版/RC 升级请先阅读[安装、协议迁移、回退和性能验收](docs/RC2_ACCEPTANCE.md)与 [V11 运维手册](docs/V11_OPERATIONS_GUIDE.md)。下文 S1–S10 是历史测试结果。新版混跑基准从计划节拍统计控制时延，并单列借用后的传输时延。

- **Phase 0 — 现代工程基建**：CMake 3.22+ / C++20、`CMakePresets.json`（`default`、`edge-no-dds`、`arm64-cross`）、Out-of-tree Protobuf 编译、无锁 3-bit HDR 延迟直方图（`cyber/statistics/metrics.h`）、`cyber_v11_bench` 与 `cyber/benchmark/ci_gate.py` 性能门禁。
- **Phase 1 — 实时性与 SHM 内核重构**：
  - 默认启用 `FutexNotifier` + `PosixSegment`，替代高频轮询 / UDP Multicast 唤醒；
  - `Block` 64-bit `(pid | lock)` 原子写锁支持 `SIGKILL` 僵尸写端自愈；
  - 默认关闭 1 GB `ProtobufArenaManager`、`CRoutine` 256 KB `mmap` + Guard Page、`DirectExecutor`；
  - 全链路 `CLOCK_MONOTONIC` + `timerfd` 驱动的 `RtTimer`，消除时间轮量化漂移。
- **Phase 2 — 传输解耦、零拷贝与原生插件**：
  - `ITransportBackend` + `TransportRegistry`（`dlopen` ABI 版本校验与延迟 `dlclose`）；
  - `CYBER_ENABLE_DDS=OFF`（`edge-no-dds`）：`libcyber.so` 零 `fastrtps`/`fastcdr` 依赖；
  - `ZeroCopyPod`、`LoanedMessage<T>` / `ShmLoanChannel<T>` 共享内存零拷贝通道、`ExtHandle` + `FdPasser`（`SCM_RIGHTS`）；
  - 可选独立动态插件（不污染核心纯 C++20 零 Rust 依赖）：
    - `plugins/transport_zenoh`：原生 `zenoh-c` 1.10.2（缓存 `express` 发布器、非阻塞 POSIX SHM 分配、零拷贝 contiguous view 接收、`MessageInfo` attachment 透传）；
    - `plugins/transport_iceoryx2`：原生 `iceoryx2-cxx` 0.10.1（`ServiceType::Ipc` 动态切片 `BestFit` 共享内存、`CyberIox2Header` 元数据、`Notifier`/`Listener` 事件驱动唤醒与 COW 无分配回调分发）。
- **Phase 3 — 生态工具链**：
  - 原生 MCAP v0 读写器（`none`/`lz4`/`zstd` + IEEE CRC32 + `ProtoDesc` 转 `FileDescriptorSet`）与 `cyber_recorder convert --to-mcap`；
  - ROS 2 Jazzy `ros_bridge` 双向消息转换（`LaserScan`、`PointCloud2`、`Odometry`、`TFMessage`）。
- **Phase 4 — 工业化与发布就绪（`v11.0.0`）**：
  - **QoS 契约（自 ABI v4 引入）**：`QosReliability`、`QosDurability`（`kTransientLocal` 锁存）、`depth` 与 `deadline_ms`/`liveliness_lease_ms` 透传；
  - **生命周期与看门狗**：`LifecycleNode` 状态机、`V11Watchdog` 故障检测/退避重启与 `cyber_v11_ctl`（`lifecycle` / `health watch` / `security check`）；
  - **安全与可观测性**：`SecurityPolicy`（Topic/RPC/Parameter ACL + Zenoh TLS/mTLS）与 `V11MetricsExporter`（`/metrics`、`/healthz`、`/topology`）；
  - **时钟与多传感器融合**：`ClockPublisher` / `ClockSubscriber`（`cyber/time/clock_sync.h` + `cyber_recorder play --clock`）与 C++20 `ExactTimeSynchronizer` / `ApproximateTimeSynchronizer`；
  - **标准安装与互操作**：完整 `cmake --install` + `find_package(CyberRT)` 下游消费验证，以及 Foxglove 兼容递归 `FileDescriptorSet` 导出（详见 [V11 运维手册](docs/V11_OPERATIONS_GUIDE.md) 与 [CHANGELOG](CHANGELOG.md)）。

---

## 机器人控制对比测试方案

下述方案对应历史 x86 容器测试（S1–S9）。[S10 的 RK3588S 对比](#rk3588s-bench)单独列出构建参数和板端限制。容器测试采用 `Release (-O3 -DNDEBUG)` 构建、`CLOCK_MONOTONIC` 绝对时间采样、CPU 绑核（控制端 `CPU 0` / 执行器与感知端 `CPU 1`）与 3 轮交错轮换执行（减小温控与宿主机漂移影响）。

### 对比矩阵（6 个变体 × 3 条传输轨道）

| 变体 | 代码基线 / 构建模式 | 传输轨道 | 评估目标 |
| :--- | :--- | :--- | :--- |
| `p0_ootb` | Phase 0 基线 (`7359df0`) 默认配置 | Track A（同 API SHM） | 历史版本开箱即用基线 |
| `p0_aligned` | Phase 0 基线 (`7359df0`) 调优对齐配置 | Track A（同 API SHM） | 剥离配置差异后的公平基线 |
| `v11_default` | CyberRT v11（含 FastDDS） | Track A / Track B (`ShmLoanChannel`) | 全功能兼容升级收益 |
| `v11_edge` | CyberRT v11 (`CYBER_ENABLE_DDS=OFF`) | Track A / Track B (`ShmLoanChannel`) | 无 DDS 边缘极简模式 + 零拷贝上限 |
| `v11_zenoh` | CyberRT v11 + `libcyber_transport_zenoh.so` (`zenoh-c 1.10.2`) | Plugin (`ITransportBackend`, TCP+SHM `express`) | 跨机/边缘统一路由插件代价与表现 |
| `v11_iceoryx2` | CyberRT v11 + `libcyber_transport_iceoryx2.so` (`iceoryx2 0.10.1`) | Plugin (`ITransportBackend`, IPC SHM + Event) | 同机零拷贝 IPC 插件实测表现 |

### 6 大机器人场景定义

| 场景 | 模拟真实负载 | 核心量化指标 |
| :--- | :--- | :--- |
| **S1 500 Hz 闭环控制** | 跨进程 1 KB JointCmd/State Ping-Pong + 150 μs 执行器负载，2000 帧/轮 × 3 轮 | 单程延迟 & RTT `p50/p99/p999`、Deadline Miss (>1200 μs)、双向内核态 CPU、`nvcsw` |
| **S2 1 kHz 周期定时器** | 1000 μs 周期控制心跳，3000 ticks/轮 × 3 轮 | 周期抖动 `p50/p99/p999/max`、Deadline Miss (>200 μs)、累计漂移 |
| **S3 混合感知与控制隔离** | 500 Hz 控制回路并发 30 Hz 2 MB RGB-D + 10 Hz 4 MB LiDAR（~107 MB/s），1500 控制帧/轮 × 3 轮 | 干扰下控制 RTT 与 Miss、4 MB 点云传输延迟 `p50/p99`、感知流吞吐 |
| **S4 黑匣子落盘录制** | 46.66 MiB 原始混合数据落盘（含 `fsync()`） | 有效写吞吐、落盘体积、压缩比、User/Sys CPU、端到端 CRC32 校验 |
| **S5 写端异常故障恢复** | 写端连续 24 次 `SIGKILL` 注入（1 KB / 512 blocks）+ 单元测试单块回收验证 | 恢复成功率、恢复延迟 `p50/p99`、脏读数、块池耗尽次数 |
| **S6 冷启动到首帧** | 10 次独立进程冷启动订阅直至收到首帧 | 首帧耗时 `p50/worst`、`VmRSS`、`PSS`、进程线程数 |

---

## 基线 vs v11（含 Zenoh / iceoryx2）量化对比结果

- **测试环境**：2 vCPU Intel Xeon 8481C，Linux `6.12.117+` 容器（`ulimit -r 0`，无 `SCHED_FIFO` 权限），统计口径为 **3 轮交错中位数**（`w:` 表示 3 轮最差值），共采集 150 条量化记录。

### 0. 静态产物与依赖 Footprint

| 产物 | `DT_NEEDED` | `ldd` 传递依赖 | 体积 (stripped / 插件) | 依赖 FastDDS/FastCDR |
| :--- | :---: | :---: | :---: | :---: |
| `p0_ootb` (`libcyber.so`) | 13 | 22 | 4.26 MB | Yes |
| `v11_default` (`libcyber.so`) | 15 | 24 | 4.41 MB | Yes |
| `v11_edge` (`libcyber.so`) | **13** | **18** | **4.03 MB** | **No (0 依赖)** |
| `libcyber_transport_zenoh.so` | 6 | — | 77 KB (+ `libzenohc.so`) | **No** |
| `libcyber_transport_iceoryx2.so` | 5 | — | 9.1 MB (自包含静态链接) | **No** |

### S1. 500 Hz 闭环控制回路（1 KB Ping-Pong + 150 μs 执行器负载，0 丢帧）

| 变体 & 轨道 | 单程 p50 / p99 / p999 (μs) | 闭环 RTT p50 / p99 (w) / p999 (μs) | Miss (>1200 μs) | 双向 Sys CPU | 双向 `nvcsw` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `p0_ootb` (Track A) | 47.40 / 103.50 / 192.98 | 281.31 / 459.95 (1121.32) / 1561.39 | 0.35% | 9.00% | 42,470 |
| `p0_aligned` (Track A) | 25.57 / 106.09 / 149.05 | 282.00 / 431.63 (445.41) / 1366.19 | 0.30% | 9.19% | 42,072 |
| `v11_default` (Track A) | **18.79 / 68.47** / 205.35 | 249.92 / 363.47 (592.76) / 1658.30 | 0.45% | **0.49%** | **5,998** |
| `v11_edge` (Track A) | 23.57 / 78.40 / 763.62 | 258.69 / 426.43 (975.71) / 1504.07 | 0.20% | 2.78% | **5,998** |
| `v11_default` (Track B) | 19.97 / 65.51 / 1051.32 | 250.74 / 364.12 (452.79) / 1417.46 | 0.35% | 1.23% | 5,998 |
| `v11_edge` (Track B) | 19.38 / 90.66 / 962.20 | 249.82 / 975.26 (1151.80) / 2304.31 | 0.55% | 1.12% | 5,994 |
| `v11_zenoh` (Plugin) | 61.69 / 182.70 / 880.39 | 265.06 / 457.70 (481.28) / 1308.05 | 0.30% | 6.50% | 20,942 |
| `v11_iceoryx2` (Plugin) | 32.92 / 93.48 / **237.00** | **208.48 / 302.07 (326.80) / 1264.09** | **0.15%** | 3.78% | 8,021 |

> **关键结论**：`v11_iceoryx2` 取得全场最低闭环 RTT（p50 **208.48 μs**，p99 **302.07 μs**，较基线分别降低 **25.9% / 34.3%**）；`v11_default` Futex SHM 则以极低系统开销（Sys CPU **0.49%**，切换 **-85.9%**）实现 18.79 μs 单程 p50；`v11_zenoh` 受用户态 Tokio 协议栈与 TCP 回路开销影响，同机小包延迟高于纯 SHM 方案，但最差 p99（481.28 μs）显著稳于基线（1121.32 μs）。

### S2. 1 kHz 周期定时器抖动（3000 ticks/轮，Deadline 200 μs）

| 变体 | 抖动 p50 / p99 (w) / p999 / max (μs) | Miss (>200 μs) | 累计漂移 (ms) | Sys CPU |
| :--- | :---: | :---: | :---: | :---: |
| `p0_ootb` (TimingWheel) | 999.30 / 1085.26 (1090.72) / 1179.67 / 1228.82 | 100.00% | 3000.00 | 4.86% |
| `p0_aligned` (TimingWheel) | 999.43 / 1078.60 (1083.49) / 1211.23 / 1438.12 | 100.00% | 3000.03 | 1.97% |
| `v11_default` (`RtTimer`) | 3.16 / 55.52 (76.01) / 345.18 / 649.75 | 0.20% | **0.00** | **1.14%** |
| `v11_edge` (`RtTimer`) | **2.50 / 43.10 (48.66)** / 334.70 / 626.94 | **0.13%** | **0.00** | 1.33% |

> **关键结论**：`RtTimer`（`timerfd` + `CLOCK_MONOTONIC`）将 1 kHz 抖动 p50 从 ~1000 μs 降至 **2.50 μs（400× 改善）**，累计漂移归零。

### S3. 混合感知与控制负载隔离（500 Hz 控制 + 30 Hz 2 MB + 10 Hz 4 MB 并发）

| 变体 & 轨道 | 干扰下控制 RTT p50 / p99 / p999 (μs) | 控制 Miss | 4 MB 点云 p50 / p99 (μs) | 感知流总吞吐 |
| :--- | :---: | :---: | :---: | :---: |
| `p0_ootb` (Track A) | 377.30 / 901.53 / 1778.42 | 0.87% | 5040.20 / 6034.31 | 106.97 MB/s |
| `v11_default` (Track A) | 265.83 / 580.38 / 1639.91 | 0.60% | 4552.08 / 5416.17 | 106.49 MB/s |
| `v11_edge` (Track A) | 260.19 / 1013.92 / 1740.70 | 0.93% | 4492.36 / 5863.58 | 106.77 MB/s |
| `v11_edge` (Track B `ShmLoanChannel`) | 267.21 / 364.51 / 1452.69 | 0.27% | **19.34 / 60.56** | 40.71 MB/s (4 MB 流) |
| `v11_zenoh` (Plugin, TCP+SHM) | 268.47 / 1154.50 / 1558.43 | 0.87% | 5230.65 / 13795.81 | 107.24 MB/s |
| `v11_iceoryx2` (Plugin, IPC SHM) | **211.11 / 299.47 / 528.86** | **0.00%** | **953.73 / 3193.30** | **107.53 MB/s** |

> **关键结论**：
> - **`v11_iceoryx2` 抗干扰隔离最优**：在满载 107.53 MB/s 感知流冲击下，500 Hz 控制回路 RTT p99 仍稳在 **299.47 μs（0.00% Miss）**，4 MB 点云 p50 较基线加速 **5.28×**（5040 → 953.73 μs）。
> - **`v11_edge` Track B (`ShmLoanChannel`) 零拷贝极限最低**：写端直接 `Loan()` 原地构造、省去写端 4 MB `memcpy`，将 4 MB 传输压至 **19.34 μs（260× 加速）**。
> - **`v11_zenoh` 定位清晰**：同机高吞吐大包受协议栈调度与内存带宽竞争影响，4 MB p99 与并发控制 p99 均逊于纯 SHM 后端，推荐仅用于**跨机 / 弱网 / 广域路由**场景。

### S4. 黑匣子落盘录制（46.66 MiB 原始数据，含 `fsync()`）

| 变体 & 格式/压缩 | 有效写吞吐 (MB/s) | 落盘体积 (MB) | 压缩比 | CPU (User / Sys) | CRC32 校验 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `p0_ootb` (`.record` / `none`) | 234.77 | 46.66 | 1.00× | 7.17% / 24.26% | No |
| `v11_default` (`.record` / `none`) | 243.68 | 46.66 | 1.00× | 8.33% / 25.83% | No |
| `v11_edge` (`.mcap` / `none`) | 98.24 | 46.64 | 1.00× | 61.37% / 33.13% | **Yes** |
| `v11_edge` (`.mcap` / `lz4`) | 115.90 | 45.79 | 1.02× | 76.99% / 16.21% | **Yes** |
| `v11_edge` (`.mcap` / `zstd`) | **256.61** | **2.33** | **19.98×** | 87.96% / **8.87%** | **Yes** |

### S5. 故障恢复（写端 `SIGKILL` 24 次注入，1 KB / 512 blocks）

| 变体 | 恢复成功 | 恢复延迟 p50 / p99 (μs) | 脏读 | 缓冲池耗尽 |
| :--- | :---: | :---: | :---: | :---: |
| `p0_ootb` | 24/24 | 1327.99 / 2092.76 | 0 | 0 |
| `v11_default` | 24/24 | 1376.45 / 2115.18 | 0 | 0 |
| `v11_edge` | 24/24 | 1371.63 / 2120.75 | 0 | 0 |

> 注：v11 `BlockRecoveryTest` 单元测试已单独验证单块 `SIGKILL` 僵尸写锁在 **1 ms** 内原子回收。

### S6. 冷启动到首帧（10 次独立进程）

| 变体 | 首帧耗时 p50 / worst (ms) | `VmRSS` (MB) | `PSS` (MB) | 线程数 |
| :--- | :---: | :---: | :---: | :---: |
| `p0_ootb` | 12.63 / 22.26 | 19.57 | 19.53 | 32 |
| `p0_aligned` | 8.40 / 9.53 | 18.95 | 18.91 | 18 |
| `v11_default` | 7.79 / 9.09 | 18.55 | 18.36 | 18 |
| `v11_edge` (`edge-no-dds`) | **2.80 / 3.89** | **6.99** | 6.89 | 5 |
| `v11_zenoh` (Plugin) | 6.70 / 7.28 | 11.13 | 5.94 | 8 |
| `v11_iceoryx2` (Plugin) | 4.33 / 4.54 | 7.30 | **4.10** | **2** |

### S7. `v11_zenoh` / `v11_iceoryx2` vs 基线（`p0_ootb`）不同数据大小与频率矩阵对比

跨进程单向延迟（发布端绑核 CPU 0、订阅端绑核 CPU 1，`CLOCK_MONOTONIC`，全用例 0.00% 丢包；`v11_zenoh` 启用默认 POSIX SHM：`shm_threshold=4096, shm_pool_mb=64`；`v11_iceoryx2` 启用默认 IPC SHM：`shm_hint=4096, buffer_size=8, wait_ms=2`）：

#### 按数据大小对比（64 B ~ 4 MB）

| 负载规格 | 吞吐 (MB/s) | `p0_ootb` p50 / p99 (μs) \| CPU | `v11_zenoh` p50 / p99 (μs) \| CPU | `v11_iceoryx2` p50 / p99 (μs) \| CPU |
| :--- | :---: | :---: | :---: | :---: |
| **64 B @ 500 Hz** | 0.03 | **30.37 / 124.20** \| 5.8% | 92.90 / 1,558.67 \| 7.2% | 34.06 / 585.24 \| **2.6%** |
| **1 KB @ 500 Hz** | 0.49 | 59.49 / **135.74** \| 6.0% | 91.00 / 742.89 \| 6.9% | **31.89** / 944.58 \| **2.5%** |
| **4 KB @ 500 Hz** | 1.96 | 33.37 / **211.24** \| 5.8% | 81.76 / 1,052.47 \| 6.4% | **28.53** / 942.95 \| **2.3%** |
| **64 KB @ 500 Hz** | 31.3 | 62.82 / **241.83** \| 6.0% | 115.93 / 2,418.72 \| 9.2% | **36.68** / 715.61 \| **3.1%** |
| **1 MB @ 30 Hz** | 30.5 | 1,442.35 / 1,883.86 \| 7.8% | 950.97 / 1,133.23 \| 4.8% | **288.68 / 331.82 \| 2.2%** |
| **1 MB @ 60 Hz** | 60.7 | 1,192.18 / 1,489.92 \| 8.7% | 777.99 / 907.69 \| 7.8% | **256.52 / 309.55 \| 3.5%** |
| **4 MB @ 10 Hz** | 41.6 | 4,979.73 / 5,506.66 \| 8.7% | 3,855.19 / 4,538.13 \| 6.5% | **915.50 / 996.50 \| 2.5%** |
| **4 MB @ 30 Hz** | 122.5 | 1,511.18 / 5,181.64 \| 12.3% | 3,687.42 / 4,737.95 \| 17.8% | **892.04 / 1,948.75 \| 6.2%** |

#### 按频率对比（固定 1 KB、64 KB、1 MB）

| 数据大小 | 频率 | `p0_ootb` p50 / p99 (μs) \| CPU | `v11_zenoh` p50 / p99 (μs) \| CPU | `v11_iceoryx2` p50 / p99 (μs) \| CPU |
| :--- | :---: | :---: | :---: | :---: |
| **1 KB** | **50 Hz** | 112.45 / **134.85** \| 4.9% | 194.98 / 1,651.58 \| 1.5% | **77.15** / 887.91 \| **1.0%** |
| **1 KB** | **200 Hz** | 102.82 / **132.66** \| 4.4% | 91.67 / 221.56 \| 2.4% | **43.55** / 1,951.61 \| **1.9%** |
| **1 KB** | **500 Hz** | 59.49 / **135.74** \| 6.0% | 91.00 / 742.89 \| 6.9% | **31.89** / 944.58 \| **2.5%** |
| **1 KB** | **1000 Hz** | **18.25 / 118.82** \| 5.0% | 52.84 / 168.35 \| 7.8% | 28.28 / 949.11 \| **4.2%** |
| **1 KB** | **2000 Hz** | 73.47 / **111.61** \| **6.4%** | 47.97 / 152.61 \| 12.4% | **24.93** / 695.80 \| 6.7% |
| **64 KB** | **50 Hz** | 199.93 / 285.33 \| 4.6% | 319.31 / 425.02 \| 2.2% | **74.84 / 110.85 \| 1.1%** |
| **64 KB** | **200 Hz** | **42.89** / 179.41 \| 4.7% | 132.60 / 244.70 \| 3.6% | 56.88 / **91.15 \| 1.8%** |
| **64 KB** | **500 Hz** | 62.82 / **241.83** \| 6.0% | 115.93 / 2,418.72 \| 9.2% | **36.68** / 715.61 \| **3.1%** |
| **1 MB** | **10 Hz** | 1,430.01 / 1,582.15 \| 5.2% | 1,036.71 / 2,909.95 \| 2.0% | **306.82 / 539.33 \| 1.2%** |
| **1 MB** | **30 Hz** | 1,442.35 / 1,883.86 \| 7.8% | 950.97 / 1,133.23 \| 4.8% | **288.68 / 331.82 \| 2.2%** |
| **1 MB** | **60 Hz** | 1,192.18 / 1,489.92 \| 8.7% | 777.99 / 907.69 \| 7.8% | **256.52 / 309.55 \| 3.5%** |

- **规律总结**：
  - **`v11_iceoryx2` 在 64 KB–4 MB 中大帧与低功耗全线领先**：1 MB @ 30/60 Hz 与 4 MB @ 10 Hz 较基线 `p0_ootb` **提速 4.6–5.4×**、CPU 降低 **60–72%**；4 MB @ 30 Hz（122 MB/s）p50 仍仅 892 μs、CPU 6.2%（不到基线一半、仅为 Zenoh 的 1/3）。单向小包在无 `SCHED_FIFO` 容器中偶发触及 `wait_ms=2` 兜底窗口使 p99 偏高（585–950 μs），但 p50（25–37 μs）与 CPU 占用始终处于最优梯队。
  - **`v11_zenoh` 在低频（≤ 200 Hz）与 1 MB 级大帧反超基线**：事件驱动消除了基线 `ConditionNotifier` 的 100 μs 轮询空转 CPU（50 Hz 省 70% CPU），1 MB @ 30–60 Hz 延迟较基线快 34–35%；高频小包（1–2 kHz）下 Tokio 热态收敛尾延迟，但总 CPU 随频率线性升至基线 ~2×。

### S8. 插件零拷贝 `Loan()` / `PublishLoaned()` 与 `spin_us` 优化前后对比（ABI v2）

在 `ITransportBackend`（ABI v2）中新增 RAII `LoanedBuffer`、`Loan()` / `PublishLoaned()` 零拷贝发布接口及 `HybridTransportRouter` 按通道前缀路由器（例如 `/ctrl/* → iceoryx2`、`/cloud/* → zenoh`），并为 `iceoryx2_backend` 增加 `spin_us=50` 自适应短自旋退避（全用例 0.00% 丢包）：

| 负载规格 | `p0_ootb` p50 / p99 (μs) \| CPU | `v11_iceoryx2`（`Publish` 拷贝） | `v11_iceoryx2_zc`（`Loan` 零拷贝 + `spin_us=50`） | 较基线 / 优化前提升 |
| :--- | :---: | :---: | :---: | :--- |
| **1 KB @ 500 Hz** | 59.49 / 135.74 \| 6.0% | 31.89 / 944.58 \| 2.5% | **33.66 / 97.31 \| 5.2%** | p99 较优化前 **-89.7%**，优于基线 |
| **1 KB @ 1000 Hz** | 18.25 / 118.82 \| 5.0% | 28.28 / 949.11 \| 4.2% | **23.23 / 85.64 \| 8.5%** | p99 较优化前 **-91.0%**，优于基线 |
| **64 KB @ 500 Hz** | 62.82 / 241.83 \| 6.0% | 36.68 / 715.61 \| 3.1% | **30.80 / 88.84 \| 5.1%** | p99 较基线低 **2.7×** |
| **1 MB @ 30 Hz** | 1,442.35 / 1,883.86 \| 7.8% | 288.68 / 331.82 \| 2.2% | **77.89 / 121.24 \| 1.5%** | p50 较基线快 **18.5×**，CPU 仅 1.5% |
| **1 MB @ 60 Hz** | 1,192.18 / 1,489.92 \| 8.7% | 256.52 / 309.55 \| 3.5% | **61.19 / 93.93 \| 1.7%** | p50 较基线快 **19.5×**，p99 < 100 μs |
| **4 MB @ 10 Hz** | 4,979.73 / 5,506.66 \| 8.7% | 915.50 / 996.50 \| 2.5% | **83.50 / 118.30 \| 1.0%** | p50 较基线快 **59.6×**，CPU 仅 1.0% |
| **4 MB @ 30 Hz**（122 MB/s） | 1,511.18 / 5,181.64 \| 12.3% | 892.04 / 1,948.75 \| 6.2% | **77.80 / 123.88 \| 1.6%** | p99 较基线低 **41.8×**，CPU 降 87% |

> **Zenoh SHM 与 `RLIMIT_MEMLOCK` 说明**：`zenoh-c 1.10.2` 的 POSIX SHM Provider 会锁定共享内存页（受 `ulimit -l` 限制）并在跨进程时分配内部 watchdog 与对端映射。在 `RLIMIT_MEMLOCK < 32 MiB` 的默认容器（如 8 MiB）中，`zenoh_backend` 默认自动回退至零丢包 TCP（避免 `ENOMEM` 导致丢帧）；在 `ulimit -l unlimited` 的实体工控机或显式配置 `shm_pool_mb` 时自动启用 `z_owned_shm_mut_t` 零拷贝 Loan。

### S9. 跨进程三路并发混跑隔离压测（`HybridTransportRouter`：1 kHz 控制 + 4 MiB @ 30 Hz 感知 + 64 KB @ 20 Hz 云端）

本节为独立 5 秒跨进程隔离压测（与上文 S1–S6 3 轮交错套件分开执行），通过 `cyber_mixed_isolation_bench` 在双独立进程间同时运行三条典型机器人链路（原生 `iceoryx2 0.10.1` + `zenoh 1.10.2`）：
- **控制流**：`/ctrl/bench_cmd`（`1 KB @ 1000 Hz`，5000 帧，`iceoryx2` 零拷贝 `LoanRaw` + `spin_us=50`）
- **感知大帧流**：`/perception/bench_4mb`（`4 MiB @ 30 Hz`，150 帧 / `120 MiB/s` ≈ `126 MB/s`，`iceoryx2` 零拷贝 `LoanRaw`）
- **云端遥测流**：`/cloud/bench_telem`（`64 KB @ 20 Hz`，100 帧，`zenoh` TCP 点对点）

| 测试模式 | 控制流收包率 | 控制 P50 / P99 / Max (μs) | 控制超期 (>1 ms) | 感知 4 MiB P50 / P99 (μs) | 云端 64 KB P50 / P99 (μs) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 单流控制基线（`solo`, `zc` 零拷贝直收） | 5000 / 5000 (100%) | 11.94 / 63.05 / 328.07 | **0.00%** | — | — |
| **三路混跑（`mixed`, `zc` 零拷贝直收）** | **5000 / 5000 (100%)** | **11.79 / 64.31 / 337.78** | **0.00%** | **19.61 / 71.45** (150/150) | **354.90 / 666.23** (100/100) |
| 三路混跑（`mixed`, `Reader<RawMessage>` 堆拷贝） | 4895 / 5000 (97.9%) | 12.96 / 228.50 / 1093.29 | 0.20% | 1500.20 / 16609.80 (150/150) | 436.39 / 596.15 (100/100) |

> **关键结论**：在全链路零拷贝（`zc`）模式下，叠加 `120 MiB/s`（≈ `126 MB/s`）的 4 MiB 感知大帧与 Zenoh 云端遥测后，1 kHz 控制流仍保持 **0.00% 丢包、0.00% 超期（>1 ms）**，P99 仅变化 `+1.26 μs`（`63.05 μs → 64.31 μs`），实现近乎零干扰的硬隔离；而若订阅端对 4 MiB 感知帧执行 `std::string` 堆拷贝（`Reader<RawMessage>`），glibc 分配器 `mmap/munmap` 锁竞争会直接拖累控制环 P99 相对 `mixed, zc` 劣化 3.55×（`64.31 μs → 228.50 μs`）。

<a id="rk3588s-bench"></a>

### S10. RK3588S 实机对比（2026-12-17）

本轮测试 `v11-dev` 的 `9b80007`。用 Phase 0（`7359df0`）对比跨进程传输，用 `c6db691` 和优化前一版 `6fc9dd4` 对比 v11 的扩容、零超时申请和高负载收发。Phase 0 不支持零超时申请和 `ShmLoanChannel`。

- **环境**为 RK3588S，8 核、3.8 GiB RAM、256 MiB `/dev/shm`，Ubuntu 22.04.3、Linux 5.10.157 SMP PREEMPT，CPU 调频策略为 `performance`。使用 GCC 11.4 交叉编译，C++20、`-O2 -DNDEBUG`，v11 关闭 DDS。
- **统计方法**为每组 3 轮，单轮延迟升序排列，取下标 `floor((N−1) × p)`。表中分位数取三轮中位数，Max 取三轮最差值。各表延迟单位均为 μs，样本不足 1,000 帧的单轮不列 P99.9。校验失败的组只报通过轮数。

#### 跨进程控制与感知

同一测试程序使用各版本的 `PosixSegment`。发送进程绑 CPU 0，接收进程绑 CPU 1，预热后按固定周期发送 3 秒。单程从申请写块前计至接收端校验序号、长度和负载首尾字节并释放读块。闭环另含 150 μs 忙等和同尺寸回包。超期按实测时延超过一个发送周期统计，未计发送线程唤醒前的调度延误。表中每格延迟依次为 **P50 / P99 / P99.9 / Max**。

| 负载 | Phase 0 · Condition | v11 · Condition | v11 · Futex（默认） | Futex 超期 / 总帧数 |
| :--- | ---: | ---: | ---: | ---: |
| 64 B × 500 Hz | 61.2 / 124.5 / 441.9 / 2308.2 | 63.9 / 126.9 / 174.4 / 1006.0 | 69.4 / 142.0 / 1250.4 / 3847.1 | 3 / 4,500 |
| 1 KiB × 1 kHz | **2/3 轮通过** | 62.4 / 127.5 / 627.4 / 4060.9 | 64.5 / 110.0 / 1053.5 / 7575.8 | 16 / 9,000 |
| 1 KiB × 4 kHz | 57.5 / 118.1 / 1137.8 / 3267.5 | 60.1 / 122.5 / 881.7 / 5094.5 | 15.2 / 96.5 / 643.1 / 3384.5 | 111 / 36,000 |
| 64 KiB × 1 kHz | 63.9 / 130.1 / 607.2 / 3253.3 | 68.0 / 127.2 / 894.2 / 4210.2 | 69.4 / 143.8 / 1840.4 / 6062.6 | 29 / 9,000 |
| 1 MiB × 60 Hz | 206.2 / 283.8 / — / 570.8 | 215.0 / 303.3 / — / 814.9 | 214.7 / 296.3 / — / 776.7 | 0 / 540 |
| 4 MiB × 30 Hz | **2/3 轮通过** | 657.1 / 796.0 / — / 990.5 | 664.7 / 768.0 / — / 911.8 | 0 / 270 |
| 1 KiB × 500 Hz 闭环 RTT | 237.4 / 370.4 / 1525.4 / 5079.4 | 244.4 / 376.5 / 914.4 / 6508.0 | 254.3 / 366.0 / 1014.7 / 7520.6 | 2 / 4,500 |

- Phase 0 首轮在 1 KiB × 1 kHz 和 4 MiB × 30 Hz 出现序号不连续，分别期望 2482、22，实际读到 2483、23。两种 v11 配置均通过全部 21 轮校验。
- 1 KiB × 4 kHz 时，Futex 将 P50 从 Phase 0 的 57.5 μs 降至 15.2 μs，接收进程 CPU 占用从单核的 4.95% 升至 10.84%。4 MiB × 30 Hz 时，v11 从 Condition 换到 Futex，接收进程占用从 4.45% 降至 0.22%。CPU 占用按进程 CPU 时间除以发送时长计算。
- 64 KiB × 1 kHz 时，Futex 的 P99.9 达 1.84 ms，高于 Phase 0 的 0.61 ms，9,000 帧中有 29 帧超过 1 ms。
- 正式三轮前有一轮预试因 Phase 0 在 64 KiB 下校验失败而中断。该轮 v11 Futex 的 1 KiB × 1 kHz 最慢达 9.63 ms，未并入表中。

> **基线限制**　板端未启用 `CONFIG_SYSVIPC`，Phase 0 默认 XSI 路径无法运行，改用 POSIX 后又复现了[旧版读端 `OpenOnly()` 循环条件错误](https://github.com/horizain/CyberRT/blob/7359df0ca32b1215ba324d519cbc6a588301bad6/cyber/transport/shm/posix_segment.cc#L253-L254)。本组统一在 `fork` 前创建数据段和通知区。测试程序只把两版 `ConditionNotifier` 通知区的 SysV 分配替换为匿名共享映射，收发代码保持原样。这里比较的是稳态路径，无法据此评价旧版默认部署或独立进程启动。

#### 8 通道同时扩容与零超时写入

每轮 8 个线程各建段 500 次，每个通道从 256 B 依次写入 64 KiB、512 KiB，扩容前同步起跑。单次延迟只计申请写块，整轮耗时包含建段、写入、旧映射读端重新映射及校验。每版本每种方式共 24,000 次，申请失败和读回异常均为 0。

| 版本 | 普通申请 P50 / P99 / P99.9 / Max | 超时设为 0 的申请 P50 / P99 / P99.9 / Max | 每轮耗时，普通 / 零超时（s） |
| :--- | ---: | ---: | ---: |
| `c6db691` | 764.8 / 2284.6 / 3668.3 / 6334.4 | 723.0 / 1964.1 / 3303.1 / 4359.5 | 2.976 / 2.808 |
| `6fc9dd4` | 965.7 / 2798.5 / 3876.8 / 5985.9 | 964.2 / 2814.0 / 3712.6 / 5219.1 | 3.226 / 3.257 |
| `9b80007` | 563.2 / 1623.7 / 2195.7 / 5558.3 | 557.7 / 1564.2 / 2158.0 / 3765.4 | 2.290 / 2.269 |

对 128 B 消息预先建池，再执行 `TryAcquireBlockToWrite(..., 0)`。子进程锁住全部块时，每版本 1,500 次均按预期返回失败。释放后每版本 60,000 次申请均成功。

| 版本 | 满池返回 P50 / P99 / Max | 空闲申请 P50 / P99 / P99.9 / Max |
| :--- | ---: | ---: |
| `c6db691` | 3710.875 / 4145.459 / 4253.667 | 0.292 / 0.584 / 0.584 / 9.917 |
| `6fc9dd4` | 3.792 / 4.084 / 40.250 | 0.292 / 0.584 / 0.875 / 5.250 |
| `9b80007` | 3.792 / 4.084 / 35.584 | 0.292 / 0.584 / 0.584 / 36.167 |

相对 `c6db691`，最新版普通扩容的 P99.9 降低 40.1%，零超时扩容的 P99.9 降低 34.7%。**超时设为 0 仍有扩容成本**。最新版零超时扩容最慢为 3.77 ms，对截止时间敏感的通道应提前按最大帧尺寸建段。

#### 4 kHz 控制流叠加 6 路后台扩容

两个进程用 `ShmLoanChannel` 传输 64 KiB 帧，目标数据率 250 MiB/s。从 `TryLoan()` 前计至接收端 `Take()` 后读取帧内时间戳，含填充、发布和唤醒。6 个线程持续独立建段并扩容至 64 KiB。每组 3 × 64,000 帧，后台扩容次数和发送用时取单轮中位数。

| 版本与配置 | P50 / P99 / P99.9 / Max | 后台扩容次数 | 发送用时（s） |
| :--- | ---: | ---: | ---: |
| `c6db691` 默认 | 21.9 / 162.5 / 2501.9 / 8017.6 | 81,861 | 16.000 |
| `6fc9dd4` 默认 | 22.2 / 133.3 / 1085.3 / 6222.1 | 85,793 | 16.000 |
| `9b80007` 默认 | 21.3 / 222.8 / 1180.4 / 7291.7 | 103,273 | 16.000 |
| `9b80007` 预热 + RR | 16.6 / 65.9 / 124.0 / 1269.3 | 100,855 | 16.000 |

- 四组各完整接收 192,000 帧，写入失败、序号或负载抽检错误、过期通知计数均为 0。`c6db691` 单独补测，另两版交错运行。
- 最新版默认配置的 P99.9 比 `c6db691` 低 52.8%，比 `6fc9dd4` 高 8.8%，最慢一帧达 **7.29 ms**。相比 `6fc9dd4`，最新版同期完成的后台扩容多 20.4%。
- 最新版两端调用 `InitPrefaulted`（预算各 24 MiB），接收线程使用 `SCHED_RR` 优先级 1，P99.9 比自身默认配置降低 89.5%。这是两项措施的合并效果，需要实时调度权限，最慢一帧仍达 1.27 ms。

另将每个后台线程设为 80 Hz，两版均使用默认调度，各收发 48,000 帧。同口径的 P50 / P99 / P99.9 / Max 从 `6fc9dd4` 的 **30.0 / 138.8 / 915.3 / 5151.1** 变为 `9b80007` 的 **30.9 / 161.9 / 896.0 / 3946.5**。

恢复 6 路不限速扩容，改为**突发发送**，最多允许 32 帧在途，每轮 64,000 帧。下表按发送循环耗时计算速率，发端等待窗口的时间计入吞吐，单帧延迟从取得窗口名额后开始计时。

| 版本 | 发送速率（帧/s） | P50 / P99 / P99.9 / Max |
| :--- | ---: | ---: |
| `c6db691` | 117,713 | 13.7 / 518.6 / 969.2 / 6714.2 |
| `6fc9dd4` | 129,287 | 14.0 / 240.6 / 743.2 / 2391.7 |
| `9b80007` | 125,276 | 13.4 / 235.1 / 732.1 / 3425.0 |

最新版突发发送速率比 `c6db691` 高 6.4%，比 `6fc9dd4` 低 3.1%。三轮测试不足以区分小幅差异与运行波动。

#### 原生插件与功能回归

`9b80007` 使用 zenoh-c 1.10.2 和 iceoryx2-cxx 0.10.1。在同一进程从 `Writer::Write` 调用前计至 `Component::Proc` 入口，发送 1 KiB Protobuf 消息，2 kHz，每轮 6,000 帧，同时运行 6 路 80 Hz 扩容。Zenoh 关闭多播，1 KiB 低于 4 KiB SHM 阈值。本组不代表跨机网络延迟或大帧零拷贝性能。

| 原生插件 | 实收 / 发送 | P50 / P99 / P99.9 / Max |
| :--- | ---: | ---: |
| zenoh | 18,000 / 18,000 | 45.5 / 104.7 / 177.3 / 1755.8 |
| iceoryx2 | 18,000 / 18,000 | 90.7 / 499.0 / 1050.6 / 1605.0 |

两组均无写入失败、序号或长度异常。实机回归 **36/36** 通过，含 Futex 恢复 12 项、Arena 安全 3 项、LoanedMessage 7 项、实时调度 4 项和原生插件加载与生命周期 10 项，无跳过。

<details>
<summary>上轮 ARM64 部署记录（未链接原生 Zenoh / iceoryx2，供历史参考）</summary>

为验证跨平台交叉编译产物与边缘无 DDS 部署链路在真实嵌入式板卡上的可用性与性能表现，使用 `aarch64-linux-gnu-g++ 11.4.0` + Ubuntu 22.04 `arm64` sysroot 交叉编译 `edge-no-dds`（`CYBER_ENABLE_DDS=OFF`，`Release`）并通过 `cmake --install` 整包部署至 RK3588 实体硬件验证：

- **实机环境**：RK3588（`aarch64`，8 核 ARMv8，3.8 GiB RAM，`ulimit -l 64 MiB`，`ulimit -r 0`），Ubuntu 22.04.3 LTS（`jammy`），内核 `Linux 5.10.157 SMP PREEMPT`。
- **部署与测试覆盖（22 / 22 套全部通过）**：
  - `setup.bash` 在 `bash -euo pipefail` 严格模式下正常生效并自动配置 `CYBER_PATH` 与 `CYBER_ZENOH_PLUGIN_PATH`；`mainboard`、`cyber_monitor`、`cyber_recorder`、`cyber_v11_ctl` 通过 `$ORIGIN/../lib:$ORIGIN/../lib/cyber/plugins` RPATH 零缺失链接运行。
  - **22 / 22** 核心测试套件实机全部通过，覆盖 SHM Arena 安全（含 Protobuf 3.12 `< 3.15` 兼容）、Futex `SIGKILL` 僵尸写锁自愈、4 MiB `LoanedMessage`、ABI v6 插件 `dlopen`、DMA-BUF `ExtHandle`、`RtTimer`、ARM64 绑核调度、`swap_aarch64.S` 协程切换、MCAP 录制回放、POD 零反序列化、三路隔离、混沌恢复、时钟同步、ACL 安全策略、Lifecycle + Watchdog、QoS、V11 Monitor、Metrics 导出、多传感器同步器、`cyber_v11_ctl` 与 E2E 系统测试（注：该轮交叉编译未链接外部 Rust/C 原生 `zenoh-c` / `iceoryx2-cxx`，对应 4 条子用例按预期自动 skip，走 ABI v6 插件与回退路径）。
- **实机基准数据**：

| 基准项 | 负载规格 | P50 (μs) | P99 (μs) | 对比 / 备注 |
| :--- | :---: | :---: | :---: | :--- |
| **`LoanedMessage` SHM 零拷贝** | 4 MiB（200 帧） | **1** | **15** | `cyber_transport_loaned_message_test` |
| **POD 零反序列化（`iceoryx2` 插件）** | 4 KB（500 帧） | **0.88** | **1.17** | vs Protobuf `1.46 / 4.67 μs`（**1.67×** 提速） |
| **POD 零反序列化（`iceoryx2` 插件）** | 64 KB（500 帧） | **3.50** | **3.79** | vs Protobuf `12.54 / 60.67 μs`（**3.58×**，P99 降 **16.0×**） |
| **POD 零反序列化（`iceoryx2` 插件）** | 1 MiB（166 帧） | **75.54** | **93.62** | vs Protobuf `337.46 / 928.38 μs`（**4.47×**，P99 降 **9.9×**） |
| **端到端 `intra`（`cyber_v11_bench`）** | 64 KB（500 帧） | **79** | **207** | min `14 μs`，avg `82.14 μs`，RSS `17.5 MiB` |
| **端到端 `shm`（`cyber_v11_bench`）** | 64 KB（200 帧） | **111** | **191** | min `28 μs`，avg `100.60 μs`，max `196 μs`，RSS `17.5 MiB` |

> **精简 ARM64 rootfs 部署提示**：若目标板卡未预装 `libglog`、`libgflags`、`libprotobuf`、`libtinyxml2`、`libunwind` 或 `libatomic1`，可将对应 `aarch64-linux-gnu` `.so` 随包置于 `<prefix>/lib/`，借助已配置的相对 RPATH 即可免安装直接运行。

</details>

### 工程选型建议与已知局限
- **单机控制与大点云**可优先评估 `v11_edge` 的 `ShmLoanChannel` 或 `v11_iceoryx2`。按实际调度权限、后台负载与截止时间验证尾延迟，不能仅凭中位数判断硬实时性。
- **跨机 / 无线弱网 / 云边协同 / 低频或 1 MB 级大帧流**：启用 `v11_zenoh` 插件，既可避开 FastDDS 多播发现风暴，也在 ≤ 200 Hz 低频和 1 MB @ 30–60 Hz 大帧场景下提供更低 CPU 与延迟（> 100 MB/s 连续大帧建议将 `shm_pool_mb` 调至 `128–256`）。
- **已知局限**：`edge-no-dds` 移除 FastDDS 动态多机发现；`ZeroCopyPod` 要求 POD 平凡可拷贝且单帧 ≤ 32 MiB；S1–S9 来自无 `SCHED_FIFO` 权限的 2 vCPU 容器，S10 来自普通 `PREEMPT` 板卡。尚未在 `PREEMPT_RT` 内核上验证。

---

## 构建与插件启用指南

### 系统依赖（Ubuntu 22.04 / 24.04 / Debian 12）
```shell
sudo apt update
sudo apt install -y g++ cmake ninja-build pkg-config \
                    libgoogle-glog-dev libgflags-dev \
                    libprotobuf-dev protobuf-compiler \
                    uuid-dev libtinyxml2-dev libncurses-dev \
                    libzstd-dev liblz4-dev libgtest-dev
# 如需 FastDDS 默认模式，额外安装：
sudo apt install -y libfastrtps-dev libfastcdr-dev
```

### 使用 CMake Presets 构建
```shell
# 1. 标准构建（含 FastDDS）
cmake --preset default
cmake --build --preset default -j$(nproc)
ctest --preset default --output-on-failure

# 2. 边缘无 DDS 构建（libcyber.so 零 FastDDS/FastCDR 依赖）
cmake --preset edge-no-dds
cmake --build --preset edge-no-dds -j$(nproc)
ctest --preset edge-no-dds --output-on-failure

# 3. 启用原生 Zenoh / iceoryx2 动态传输插件（需提前安装 zenohc / iceoryx2-cxx）
cmake -G Ninja -S . -B build/edge-plugins \
  -DCMAKE_BUILD_TYPE=Release \
  -DCYBER_ENABLE_DDS=OFF \
  -DCYBER_ENABLE_ZENOH=ON \
  -DCYBER_ENABLE_ICEORYX2=ON \
  -DCMAKE_PREFIX_PATH="/path/to/zenohc;/path/to/iceoryx2-install"
cmake --build build/edge-plugins -j$(nproc)
```

---

## 常用命令行工具

```shell
# 零 DDS 模式下需先指定 Zenoh 插件路径（或通过 --plugin 显式传入）
export CYBER_ZENOH_PLUGIN_PATH=/opt/cyberrt-v11/lib/cyber/plugins/libcyber_transport_zenoh.so

# V11 零 DDS 控制面、健康监控与 ACL 预检（替代原需 CYBER_BUILD_PYTHON=ON 的旧版 Python CLI）
cyber_v11_ctl node list
cyber_v11_ctl lifecycle get <node_name>
cyber_v11_ctl health watch --json
cyber_v11_ctl --security-policy ./acl.conf security check <role> topic pub <topic>
cyber_v11_ctl gov healthz --endpoint 127.0.0.1:9090 --json
cyber_v11_ctl gov metrics --endpoint 127.0.0.1:9090 --filter cyber_delivery_
cyber_v11_ctl gov topology --endpoint 127.0.0.1:9090 --json
cyber_monitor

# 录制、仿真时钟回放与 v11 原生 MCAP 转换
cyber_recorder record --mcap -z zstd -o run.mcap -a --plugin "$CYBER_ZENOH_PLUGIN_PATH"
cyber_recorder play -f run.mcap --zero-dds --clock --clock-hz 100 --plugin "$CYBER_ZENOH_PLUGIN_PATH"
cyber_recorder convert -f input.record -o output.mcap -z zstd
```

`cyber_monitor` 的 Zenoh 流控与采样预览（`--zenoh-preview` 需发布端显式开启 `monitor_preview=1`）详见 [Zenoh 流控与采样预览指南](docs/zenoh_flow_control.md)。

订阅端默认异步投递、DAG 过期检查、TTL 与端到端验证详见 [订阅端隔离投递与 TTL 指南](docs/reader_delivery.md)。

### Linux 跨 UID 同组 SHM 共享（opt-in）
默认权限不变；仅当环境中显式设置 `CYBER_SHM_GROUP_ACCESS=1` 时，新建的 `MappingLock`、`PosixSegment`、`XsiSegment` 与 `FutexNotifier` 才使用 `0660`（仅对新建 fd 执行 `fchmod`，不改 umask，也不修改已有对象）。同组进程需使用相同有效 gid（如通过 `sg` / `newgrp` 或 `setgid`），并各自设置该环境变量；对象无 world 写权限。启用前遗留的 `0600` 或组不可写对象需由原属主或 root 手动清理后重启。非属主同组进程可读写和附加，但不能扩容或删除旧对象（`Recreate` 会失败并保留旧映射），扩容、`shm_unlink` 与 `ipcrm` 清理须由对象属主执行。

更多运维部署、可观测性端点与故障排障细节请参阅 [V11 运维手册](docs/V11_OPERATIONS_GUIDE.md)。
