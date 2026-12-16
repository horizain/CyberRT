# Changelog

All notable changes to CyberRT V11 (`v11-dev`) are documented in this file.

## [v11.0.0-rc1] - 2026-12-16

### Highlights
CyberRT V11 (`v11.0.0-rc1`) completes the 4-stage core modernization plus full P0/P1/P2 industrial readiness milestones on top of Apollo CyberRT v10.0.0, delivering a zero-DDS-capable, C++20, plugin-extensible real-time robotics middleware.

### Added
- **Core Modernization (Stages 1–4 & TUI)**:
  - CMake 3.22+ / C++20 build system, `CMakePresets.json` (`default`, `edge-no-dds`, `arm64-cross`), lock-free 3-bit HDR latency histogram (`cyber/statistics/metrics.h`), `cyber_v11_bench`, and `cyber/benchmark/ci_gate.py`.
  - `FutexNotifier` + `PosixSegment` with 64-bit `(pid | lock)` `SIGKILL`-resilient block recovery, `CLOCK_MONOTONIC` + `timerfd` `RtTimer`, and C++20 `CoroExecutor` (`CoroTask`, `AsyncChannel`).
  - `ITransportBackend` plugin ABI + declarative `HybridTransportRouter`（`Writer`/`Reader` 混合路由）, `ShmLoanChannel<T>`, `LoanedPod<T>`/`kPodView` 零反序列化 POD 数据平面, `ExtHandle` (`SCM_RIGHTS` DMA-BUF/CUDA IPC/FD passing), native `zenoh-c 1.10.2` and `iceoryx2-cxx 0.10.1` `.so` plugins, `CYBER_ENABLE_DDS=OFF` zero-FastDDS edge mode, and 3-way mixed isolation / 1-to-4 fanout backpressure benchmarks.
  - Zero-DDS Zenoh Queryable RPC (`Service`/`Client`), parameter service, `ZenohTopologyBeacon`, `cyber_v11_ctl`, lazy-subscribing `cyber_monitor` V11 TUI, and ROS 2 Jazzy `ros_bridge`.
- **Industrial P0 (PR #34–#37)**:
  - Zero-DDS `cyber_recorder` (`record`/`play`/`info` over native MCAP v0 with `none`/`lz4`/`zstd` and IEEE CRC32).
  - Transport ABI v4 QoS contract (`QosReliability`, `QosDurability` `kTransientLocal` latch cache, `depth`, `deadline_ms`, `liveliness_lease_ms`) across router, Zenoh, and iceoryx2 plugins.
  - `LifecycleNode` / `LifecycleClient` state machine and `V11Watchdog` / `HeartbeatEmitter` (`kHealthy` / `kSuspect` / `kDegraded` / `kDead` + restart backoff).
  - `SecurityPolicy` wildcard ACL engine (Topic / RPC / Parameter) with atomic denial counters, plus Zenoh TLS/mTLS (`tls=1`/`mtls=1`/`ca`/`cert`/`key`).
- **Industrial P1 (PR #38–#41)**:
  - `ClockPublisher` / `ClockSubscriber` (`cyber/time/v11_clock_sync.h`, `ZCK1` binary clock frames) and `cyber_recorder play --clock` simulation clock driving.
  - `V11MetricsExporter` HTTP server (`/metrics` Prometheus, `/healthz` 200/503 probe, `/topology` JSON).
  - C++20 `ExactTimeSynchronizer` & `ApproximateTimeSynchronizer` multi-sensor time alignment (`cyber/data/message_synchronizer.h`).
  - `cyber_v11_ctl` control-plane upgrade (`lifecycle get/set`, `health watch`, fail-closed offline `security check`).
- **Release Readiness P2 (PR #42–#45)**:
  - Full-stack multi-process integration & fault-injection E2E test suite (`cyber_v11_e2e_system_test`).
  - `cmake --install` packaging, relocatable `cyber.pc`, `CyberRTConfig.cmake` (`CyberRT::cyber`, `cxx_std_20`, `CyberRT_PLUGIN_DIR`), and standalone `tests/downstream_consumer` CI verification.
  - Recursive topological Protobuf `FileDescriptorSet` builder (`BuildProtobufFileDescriptorSet`, `McapWriter::AddProtobufSchema`, `V11McapRecordOptions::channel_message_types`) for Foxglove Studio interoperability.
  - [docs/V11_OPERATIONS_GUIDE.md](docs/V11_OPERATIONS_GUIDE.md) industrial operations guide and `v11.0.0-rc1` release documentation.

### Fixed
- Resolved `iceoryx2` sample-loan exhaustion crash under high fan-out and added `SIGKILL` chaos recovery tests (PR #25).
- Fixed `ReentrantRWLockTest` concurrency race and duplicate CI workflow triggers (PR #33).

### Migration Notes (v10.0.0 → v11.0.0-rc1)
- Requires C++20 and CMake 3.22+; downstream CMake projects should consume `find_package(CyberRT 11.0 REQUIRED COMPONENTS core record proto)` and link `CyberRT::cyber`.
- When built with `CYBER_ENABLE_DDS=OFF`, cross-process communication requires loading `libcyber_transport_zenoh.so` or `libcyber_transport_iceoryx2.so` (`--plugin` or `CYBER_ZENOH_PLUGIN_PATH`).
- `FutexNotifier` + `PosixSegment` and `CLOCK_MONOTONIC` `RtTimer` are enabled by default; 1 GB `ProtobufArenaManager` and legacy Python CLIs (`CYBER_BUILD_PYTHON=OFF`) are disabled by default.
