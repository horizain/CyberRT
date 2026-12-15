# Apollo CyberRT v11.0.0

![CyberRT](https://raw.githubusercontent.com/wiki/minhanghuang/CyberRT/docs/CyberRT.gif)

CyberRT v11 在保留 Apollo CyberRT v10.0.0 核心 API 兼容性的基础上，面向现代机器人实时控制与边缘部署完成了四阶段底层重构（C++20 / CMake 3.22+、Futex + POSIX SHM 死锁自愈、单调时钟与 `timerfd` 硬实时定时器、可插拔无 DDS 边缘传输与零拷贝 `LoanedMessage<T>`、原生 MCAP 黑匣子录制与 ROS 2 Jazzy 桥接）。

## Build Status

| Target                |  Actions Status   |
| -------------         | :-----:           |
| CyberRT v11 CI (`default` & `edge-no-dds`) | [![CyberRT v11 CI](https://github.com/horizain/CyberRT/actions/workflows/ci-v11.yml/badge.svg?branch=v11-dev)](https://github.com/horizain/CyberRT/actions/workflows/ci-v11.yml) |
| Ubuntu 18.04 x86_64 (v10)  | [![Ubuntu 18.04 x86_64 build v10.0.0](https://github.com/minhanghuang/CyberRT/actions/workflows/x86-build-ubuntu18-v10.0.0.yaml/badge.svg?branch=v10.0.0)](https://github.com/minhanghuang/CyberRT/actions/workflows/x86-build-ubuntu18-v10.0.0.yaml) |
| Ubuntu 20.04 x86_64 (v10)  | [![Ubuntu 20.04 x86_64 build v10.0.0](https://github.com/minhanghuang/CyberRT/actions/workflows/x86-build-ubuntu20-v10.0.0.yaml/badge.svg?branch=v10.0.0)](https://github.com/minhanghuang/CyberRT/actions/workflows/x86-build-ubuntu20-v10.0.0.yaml) |
| Ubuntu 22.04 x86_64 (v10)  | [![Ubuntu 22.04 x86_64 build v10.0.0](https://github.com/minhanghuang/CyberRT/actions/workflows/x86-build-ubuntu22-v10.0.0.yaml/badge.svg?branch=v10.0.0)](https://github.com/minhanghuang/CyberRT/actions/workflows/x86-build-ubuntu22-v10.0.0.yaml) |
| Ubuntu 24.04 x86_64 (v10)  | [![Ubuntu 24.04 x86_64 build v10.0.0](https://github.com/minhanghuang/CyberRT/actions/workflows/x86-build-ubuntu24-v10.0.0.yaml/badge.svg?branch=v10.0.0)](https://github.com/minhanghuang/CyberRT/actions/workflows/x86-build-ubuntu24-v10.0.0.yaml) |

## Table of Contents
1. [What's New in v11](#whats-new-in-v11)
2. [Robot Control Benchmark (Baseline vs v11)](#robot-control-benchmark-baseline-vs-v11)
3. [Environment Setup](#environment-setup)
4. [Build Instructions](#build-instructions)
5. [Examples](#examples)
6. [Tools](#tools)
7. [Package Installation](#package-installation)

---

## What's New in v11

- **Phase 0 — 现代工程基建**：CMake 3.22+ / C++20、`CMakePresets.json`（`default`、`edge-no-dds`、`arm64-cross`）、Out-of-tree Protobuf 编译、无锁 3-bit HDR 延迟直方图（`metrics.h`）、`cyber_v11_bench` 与 `ci_gate.py` 性能门禁。
- **Phase 1 — 实时性与 SHM 内核升级**：
  - `FutexNotifier` + `PosixSegment` 作为默认共享内存通知与段实现，替代高频轮询/UDP multicast 唤醒；
  - `Block` 64-bit `(pid | lock)` 原子写锁支持 `SIGKILL` 僵尸写端自愈；
  - 默认关闭的 1GB `ProtobufArenaManager`、`CRoutine` 256KB `mmap` + Guard Page、`DirectExecutor`；
  - 全链路 `CLOCK_MONOTONIC` 与基于 `timerfd` 的 `RtTimer`（消除时间轮量化抖动与累积漂移）。
- **Phase 2 — 传输解耦、零拷贝与无 DDS 边缘模式**：
  - `ITransportBackend` + `LocalTransportBackend` + `TransportRegistry`（`dlopen` ABI 校验）；
  - `CYBER_ENABLE_DDS=OFF`（`edge-no-dds` 预设）：`libcyber.so` 零 `fastrtps`/`fastcdr` 依赖；
  - `ZeroCopyPod`、`LoanedMessage<T>` / `ShmLoanChannel<T>` 共享内存零拷贝通道、`ExtHandle` + `FdPasser`（`SCM_RIGHTS`）；
  - 可选 `plugins/transport_zenoh` 与 `plugins/transport_iceoryx2` 传输插件脚手架。
- **Phase 3 — 生态工具链升级**：
  - 原生 MCAP v0 读写器（支持 `none` / `lz4` / `zstd` 压缩、IEEE CRC32 校验、Apollo `ProtoDesc` 转 `google::protobuf::FileDescriptorSet`）及 `cyber_recorder convert --to-mcap`；
  - ROS 2 Jazzy `ros_bridge` 双向消息转换（`LaserScan`、`PointCloud2`、`Odometry`、`TFMessage`）。

---

## Robot Control Benchmark (Baseline vs v11)

在统一 `Release (-O3 -DNDEBUG)` 构建、3 轮交错运行（共 112 条量化记录）下，将 **Phase 0 基线**（`7359df0`：`p0_ootb` 默认配置、`p0_aligned` 对齐配置）与 **CyberRT v11**（`ce053de`：`v11_default`、`v11_edge` 无 DDS 边缘模式）在 6 个典型机器人控制与感知场景下进行全方位量化对比。

- **测试环境**：2 vCPU Intel Xeon 8481C，Linux `6.12.117+` 容器环境，`ulimit -r 0`（无 `SCHED_FIFO` 硬实时权限），`CLOCK_MONOTONIC` 绝对时间采样。
- **双轨对照**：`Track A` 为原版同 API SHM（零业务代码改动）；`Track B` 为 v11 `ShmLoanChannel<T>` 零拷贝通道。
- **统计口径**：3 轮交错中位数（`w:` 表示 3 轮最差值）。

### 0. 静态产物与依赖footprint

| 变体 | `DT_NEEDED` | `ldd` 传递依赖 | `libcyber.so` (stripped) | 依赖 FastDDS/FastCDR |
| :--- | :---: | :---: | :---: | :---: |
| `p0_ootb` (基线) | 13 | 22 | 4.26 MB | Yes |
| `v11_default` | 15 | 24 | 4.41 MB | Yes |
| `v11_edge` (`edge-no-dds`) | **13** | **18** | **4.03 MB** | **No (0 依赖)** |

### S1. 500 Hz 闭环控制回路（1 KB Ping-Pong + 150 μs 执行器负载，2000 帧/轮）

| 变体 & 轨道 | 单程延迟 p50 / p99 / p999 (μs) | 闭环 RTT p50 / p99 (w) / p999 (μs) | Deadline Miss (>1200 μs) | 双向内核态 CPU | 双向自愿上下文切换 (`nvcsw`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `p0_ootb` (Track A) | 47.40 / 103.50 / 192.98 | 281.31 / 459.95 (1121.32) / 1561.39 | 0.35% | 9.00% | 42,470 |
| `p0_aligned` (Track A) | 25.57 / 106.09 / 149.05 | 282.00 / 431.63 (445.41) / 1366.19 | 0.30% | 9.19% | 42,072 |
| `v11_default` (Track A) | **18.79 / 68.47** / 205.35 | **249.92 / 363.47** (592.76) / 1658.30 | 0.45% | **0.49%** | **5,998** |
| `v11_edge` (Track A) | 23.57 / 78.40 / 763.62 | 258.69 / 426.43 (975.71) / 1504.07 | **0.20%** | 2.78% | **5,998** |
| `v11_default` (Track B) | 19.97 / 65.51 / 1051.32 | 250.74 / 364.12 (452.79) / 1417.46 | 0.35% | 1.23% | 5,998 |
| `v11_edge` (Track B) | 19.38 / 90.66 / 962.20 | 249.82 / 975.26 (1151.80) / 2304.31 | 0.55% | 1.12% | 5,994 |

> **关键结论**：Futex 唤醒使自愿上下文切换从 ~42,470 降至 **5,998（-85.9%）**，内核态 CPU 占用从 9.0% 降至 **0.49%（-94.6%）**，同 API 单程 p50 延迟降低 **60.4%**（47.4 → 18.79 μs）。

### S2. 1 kHz 周期定时器抖动（3000 ticks/轮，Deadline 200 μs）

| 变体 | 抖动 p50 / p99 (w) / p999 / max (μs) | Deadline Miss (>200 μs) | 累计漂移 (ms) | 内核态 CPU |
| :--- | :---: | :---: | :---: | :---: |
| `p0_ootb` (TimingWheel) | 999.30 / 1085.26 (1090.72) / 1179.67 / 1228.82 | 100.00% | 3000.00 | 4.86% |
| `p0_aligned` (TimingWheel) | 999.43 / 1078.60 (1083.49) / 1211.23 / 1438.12 | 100.00% | 3000.03 | 1.97% |
| `v11_default` (`RtTimer`) | 3.16 / 55.52 (76.01) / 345.18 / 649.75 | 0.20% | **0.00** | **1.14%** |
| `v11_edge` (`RtTimer`) | **2.50 / 43.10 (48.66)** / 334.70 / 626.94 | **0.13%** | **0.00** | 1.33% |

> **关键结论**：v11 `RtTimer`（`timerfd` + `CLOCK_MONOTONIC`）彻底消除旧时间轮 ~1 ms 量化漂移，抖动 p50 从 ~1000 μs 降至 **2.50 μs（400× 改善）**，1 kHz 达标率从 0% 提升至 **99.87%**，累计漂移归零。

### S3. 混合感知与控制负载隔离（500 Hz 控制 + 30 Hz 2 MB 相机 + 10 Hz 4 MB 点云并发）

| 变体 & 轨道 | 控制 RTT p50 / p99 / p999 (μs) | 控制 Miss | 4 MB 点云传输 p50 / p99 (μs) | 感知流总吞吐 |
| :--- | :---: | :---: | :---: | :---: |
| `p0_ootb` (Track A) | 377.30 / 901.53 / 1778.42 | 0.87% | 5040.20 / 6034.31 | 106.97 MB/s |
| `v11_default` (Track A) | 265.83 / 580.38 / 1639.91 | 0.60% | 4552.08 / 5416.17 | 106.49 MB/s |
| `v11_edge` (Track A) | 260.19 / 1013.92 / 1740.70 | 0.93% | 4492.36 / 5863.58 | 106.77 MB/s |
| `v11_edge` (Track B `ShmLoanChannel`) | **267.21 / 364.51 / 1452.69** | **0.27%** | **19.34 / 60.56** | 40.71 MB/s (4 MB 流) |

> **关键结论**：大载荷场景下，v11 Track B 零拷贝将 4 MB 点云传输 p50 从 **5040 μs 降至 19.34 μs（260× 加速）**、p99 从 6034 μs 降至 **60.56 μs（99.6× 加速）**，同时避免带宽争抢使并发 500 Hz 控制回路 RTT p99 从 901.53 μs 降至 **364.51 μs（-59.6%）**。

### S4. 黑匣子落盘录制（46.66 MiB 原始数据，含 `fsync()`）

| 变体 & 格式/压缩 | 有效写吞吐 (MB/s) | 落盘体积 (MB) | 压缩比 | CPU (User / Sys) | CRC32 校验 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `p0_ootb` (`.record` / `none`) | 234.77 | 46.66 | 1.00× | 7.17% / 24.26% | No |
| `v11_default` (`.record` / `none`) | 243.68 | 46.66 | 1.00× | 8.33% / 25.83% | No |
| `v11_edge` (`.mcap` / `none`) | 98.24 | 46.64 | 1.00× | 61.37% / 33.13% | **Yes** |
| `v11_edge` (`.mcap` / `lz4`) | 115.90 | 45.79 | 1.02× | 76.99% / 16.21% | **Yes** |
| `v11_edge` (`.mcap` / `zstd`) | **256.61** | **2.33** | **19.98×** | 87.96% / **8.87%** | **Yes** |

> **关键结论**：原生 MCAP + Zstd 在提供端到端 IEEE CRC32 校验的同时，将体积压缩 **19.98×**（46.66 MB → 2.33 MB），落盘有效吞吐反而超过无压缩 `.record`（256.61 vs 234.77 MB/s），代价为更高的用户态压缩 CPU 占用。

### S5. 故障恢复（写端 `SIGKILL` 24 次注入，1 KB / 512 blocks）

| 变体 | 恢复成功 | 恢复延迟 p50 / p99 (μs) | 脏读 | 缓冲池耗尽 |
| :--- | :---: | :---: | :---: | :---: |
| `p0_ootb` | 24/24 | 1327.99 / 2092.76 | 0 | 0 |
| `v11_default` | 24/24 | 1376.45 / 2115.18 | 0 | 0 |
| `v11_edge` | 24/24 | 1371.63 / 2120.75 | 0 | 0 |

> 注：在 1 KB 512 块大池下 24 次注入未触发块池耗尽；v11 `BlockRecoveryTest` 单元测试已单独验证单块 `SIGKILL` 僵尸写锁在 **1 ms** 内原子回收。

### S6. 冷启动到首帧（10 次独立进程启动）

| 变体 | 首帧耗时 p50 / worst (ms) | `VmRSS` (MB) | `PSS` (MB) | 线程数 |
| :--- | :---: | :---: | :---: | :---: |
| `p0_ootb` | 12.63 / 22.26 | 19.57 | 19.53 | 32 |
| `p0_aligned` | 8.40 / 9.53 | 18.95 | 18.91 | 18 |
| `v11_default` | 7.79 / 9.09 | 18.55 | 18.36 | 18 |
| `v11_edge` (`edge-no-dds`) | **2.80 / 3.89** | **6.99** | **6.89** | **5** |

> **关键结论**：`v11_edge` 剥离 FastDDS 后，冷启动首帧加速 **4.5×**（12.63 → 2.80 ms），常驻内存 `VmRSS` 下降 **64.3%**（19.57 → 6.99 MB），线程数从 32 降至 **5（-84.4%）**。

### 已知局限与使用权衡
- `edge-no-dds` 模式移除 FastDDS 动态多机服务发现，适用于单机/边缘确定性进程间通信或配合外置传输插件使用。
- `ZeroCopyPod` / `LoanedMessage<T>` 要求消息为平凡可拷贝（trivially copyable）POD 类型且单帧不超过 32 MiB 并满足对齐约束。
- 本次基准运行于无 `SCHED_FIFO` 权限的 2 vCPU 虚拟化容器（`ulimit -r 0`），p999 尾延迟包含宿主机 CFS 调度噪声；在具备 `PREEMPT_RT` + 核隔离的实体工控机上实时抖动表现将进一步收敛。

---

## Environment Setup

Before building, ensure your system has the following dependencies installed:
```shell
sudo apt update
sudo apt install -y wget g++ cmake ninja-build pkg-config autoconf automake \
                    libcurl4-openssl-dev uuid-dev libncurses5-dev \
                    libtool python3-dev python3-pip libtiff-dev \
                    libeigen3-dev libsqlite3-dev sqlite3 \
                    libzstd-dev liblz4-dev
```
```shell
python3 -m pip install protobuf==3.14.0
```

| dependence   |  v9.0.0           |  v10.0.0  |  v11.0.0  |
| :---: |  :---: |:---:|:---:|
| C++ STANDARD |   `C++14`           |   `C++17`    |   `C++20`    |
| CMake        |   `3.5+`            |   `3.5+`     |   `3.22+`    |
| gcc/g++      |   `system default`  |   `8.1+`     |   `11+`      |
| FastDDS      |   `v1.5.0`          |   `v2.14.3`  |   `v2.14.3` (optional via `CYBER_ENABLE_DDS=OFF`) |
| Protobuf     |   `v3.14.0`         |   `v3.14.0`  |   `v3.14.0` / system |
| MCAP / ROS 2 |   -                 |   -          |   Native MCAP v0 (Zstd/LZ4) + ROS 2 Jazzy Bridge |

## Build Instructions

### Option A: CMake Presets (Recommended for v11)

```shell
# Standard build (with FastDDS)
cmake --preset default
cmake --build --preset default -j$(nproc)
ctest --preset default --output-on-failure

# Edge build (zero FastDDS/FastCDR dependencies)
cmake --preset edge-no-dds
cmake --build --preset edge-no-dds -j$(nproc)
ctest --preset edge-no-dds --output-on-failure
```

### Option B: Classic Build

1. Clone the Repository
```shell
git clone https://github.com/horizain/CyberRT.git
```

2. Install third-party Dependencies

Run the following command to install required third-party libraries:
```shell
python3 install.py
# Alternatively, specify platform, installation path, or proxy:
# python3 install.py --platform <your-platform-machine> --install_prefix <your-install-path> --proxy <github or gitee>
```

For users in China, use `Gitee` to download dependencies:
```shell
# 国内用户可以通过gitee下载依赖库
python3 install.py --proxy gitee
```

After installation, set up the environment:
```shell
source install/setup.bash
```

3. Build CyberRT

Create a build directory and compile:
```shell
mkdir build && cd build
cmake ..
make -j$(nproc)
```

## Examples

1. Publisher/Subscriber

- Publisher(talker)

```shell
source setup.bash
./cyber/examples/cyber_example_talker
```

- Subscriber(listener)

```shell
source setup.bash
./cyber/examples/cyber_example_listener
```

2. Component Example

Launch the component example:
```shell
source setup.bash
cyber_launch start share/examples/common_component_example/common.launch
./cyber/examples/common_component_example/channel_prediction_writer
./cyber/examples/common_component_example/channel_test_writer
```

3. Log Directory(optional)

**The Cyber log storage path is similar to `ROS` and is saved in `~/.cyber/log`**

If you want to modify the log storage path, you can change the `GLOG_log_dir` environment variable as follows:

```shell
# export GLOG_log_dir=/path/to/cyber/log
```

## Tools

CyberRT provides various tools for debugging and development:

1. Channel Tools

- List active channels

```shell
source setup.bash
cyber_channel list
```

Example output:

```shell
The number of channels is:  1
/apollo/test
```

- Echo channel messages
```shell
source setup.bash
cyber_channel echo /apollo/test
```

![echo](https://raw.githubusercontent.com/wiki/minhanghuang/CyberRT/docs/cyber_echo.png)

- More channel commands

```shell
Commands:
	cyber_channel list	list active channels
	cyber_channel info	print information about active channel
	cyber_channel echo	print messages to screen
	cyber_channel hz	display publishing rate of channel
	cyber_channel bw	display bandwidth used by channel
	cyber_channel type	print channel type
```

2. Node Tools

```shell
Commands:
	cyber_node list 	List active nodes.
	cyber_node info 	Print node info.
```

3. Service Tools

```shell
Commands:
	cyber_service list	list active services
	cyber_service info	print information about active service
```

4. Launch System

```shell
cyber_launch start share/examples/common_component_example/common.launch
```

5. Monitor

```shell
cyber_monitor
```

6. Recorder (including v11 Native MCAP conversion)

```shell
Commands:
	cyber_recorder info	Show information of an exist record.
	cyber_recorder play	Play an exist record.
	cyber_recorder record	Record same topic.
	cyber_recorder split	Split an exist record.
	cyber_recorder recover	Recover an exist record.
	cyber_recorder convert --to-mcap	Convert .record to native MCAP v0 (Zstd/LZ4 + CRC32).
```

## Package Installation

```shell
cmake -DCMAKE_INSTALL_PREFIX=/you/install/path ..
make -j$(nproc)
make package
sudo dpkg -i package/*.deb
```

Example CMakeLists.txt usage:

```cmake
# CMakeLists.txt
find_package(PkgConfig REQUIRED)
pkg_check_modules(Cyber REQUIRED cyber)
include_directories(
  ${Cyber_INCLUDE_DIRS}
)
link_directories(${Cyber_LIB_DIRS})
target_link_libraries(${TARGET_NAME}
  ${Cyber_LIBRARIES}
)
```

#### This README provides an overview of CyberRT's setup, build process, v11 benchmarks, and tools. Feel free to contribute or raise issues for any improvements!
