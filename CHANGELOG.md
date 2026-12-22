# Changelog

All notable changes to CyberRT V11 (`v11-dev`) are documented in this file.

## [v11.0.0] - 2026-12-22

### GA Release Readiness, Security & Durability Hardening
- **Packaging & CI release gate**: Cleared default `CYBER_PACKAGE_PRERELEASE` (`""` for `11.0.0` GA), added `-DCYBER_REQUIRE_NATIVE_PLUGINS=ON` hard-fail guard against silent Zenoh/iceoryx2 shim fallback, enabled `tags: ['v11.*']` CI triggers, and aligned subproject versions (`cyber/tools`, `cyber/examples`) to `11.0.0`.
- **Control-plane ACL enforcement**: Enforced `HybridTransportRouter::Authorize()` across `HeartbeatEmitter::EmitOnce()`, `LifecycleNode::StartControlPlane()`, and `LifecycleClient::{GetState,ChangeState}` so strict `SecurityPolicy` governs heartbeat and lifecycle RPC traffic.
- **MCAP crash durability & truncated recovery**: Added `McapWriterOptions::{fsync_on_close,fsync_on_chunk}` (`fsync`/`fdatasync` + parent directory sync) and `McapReadOptions::allow_truncated_recovery` sequential chunk recovery in `McapStreamReader` for power-loss-truncated bags.
- **GA Upgrade & ABI Notice**:
  - **SHM layout `CYBRSHM2` v2 (`5f0cf45`)**: Removed virtual destructors from `State`/`Block` and added cross-process magic/version checks. Stop pre-RC3 processes and clean `/dev/shm/cyber_shm_*` before starting `v11.0.0`.
  - **C++ inline struct ABI**: `ReaderConfig`, `DeliveryOptions`, and `DeliveryStats` (including `alignas(64)`) changed layout relative to RC1/RC2 under unchanged `libcyber.so.11` SONAME and plugin ABI `6`. Rebuild and deploy core, plugins, components, and applications together.

## [v11.0.0-rc3] - 2026-12-21

### RC3 hardening, runtime governance & hot-path convergence (#60–#64)

- **CI memory & UB gate (#60)**: Added `build-asan-ubsan` GitHub Actions job running AddressSanitizer + UndefinedBehaviorSanitizer across core transport, scheduler, timer, logger, governance, security, POD, MCAP, and synchronizer suites; fixed SHM/plugin teardown and edge-case bugs.
- **Runtime governance & `RtTimerGroup` integration (#61–#62)**: Wired `RuntimeGovernance` (`V11MetricsExporter`, `V11Watchdog`, `HeartbeatEmitter`, `LifecycleNode`) and `CYBER_TIMER_BACKEND=rt` (`RtTimerGroup`) into `mainboard` via environment variables; added `cyber_v11_ctl gov healthz|metrics|topology` HTTP probe subcommands.
- **P0 security, signal-safety & concurrency hardening (#63)**: Enforced ACL checks on `CreatePublisherHandle` and `DynamicWriter::Loan` and closed confused-deputy channel mismatch on handle publish; eliminated `RtTimerGroup::RemoveTimer` callback use-after-free via drain wait without self-deadlock; switched `TimerComponent` latency sampling to `Time::MonoTime()`; removed non-async-signal-safe profiler calls from `mainboard` `SIGTERM`; added `AsyncLogger` OOM fallback, `ShmDispatcher::Shutdown()` futex wake, per-call-safe `AbandonBackendsAtExit()`, and non-blocking `poll()` multiplexing in `V11MetricsExporter`.
- **Governance completion, hot-path fast paths & packaging convergence (#64)**: Populated full `/topology` fields (`timestamp_ns`, `writers`, `readers`, `services`, `clients`, `channel_backends`) and auto-attached `SecurityPolicy` in `RuntimeGovernance`; added atomic `active_latch_count_` fast paths in Zenoh/iceoryx2 plugins, cache-line (`alignas(64)`) separation in `DeliveryStats`, and fork-safe cached `SelfPid()` in `Block`; fixed `ros_bridge` `CYBER_HAS_ROS2_JAZZY` guards, synced `setup.zsh.in` with `setup.bash.in`, expanded `tests/downstream_consumer` and ASan/UBSan CI coverage.

### Changes since RC1

- #46–#51 and follow-up fixes through `b8ac335` cover ARM64 deployment, offline health checks, component routing, SHM growth and lease recovery, QoS ordering, coroutine migration and plugin shutdown. Group SHM access requires explicit opt-in.
- #52–#55 add separate Zenoh bulk and control sessions, monitor previews, slow-reader isolation, delivery TTL checks and PTP/Chrony clock diagnostics.
- `df40224` and #56–#58 add POD schema discovery, layout checks, dynamic Protobuf bridging, monitor trends and offline POD decoding in the recorder. Update includes for headers that dropped the `v11_` prefix.
- #59 introduces transport ABI 6 with bound publishers, v4 sharded SHM notifications, stack and memory preparation, timer groups and asynchronous logging. Coordinate notification protocol changes across processes.

### RC2 fixes and verification

- Preserve retained notifications after ring wrap and share one deadline across block retries. Count overflows, overwritten positions, incomplete positions and expired receive budgets separately. Add explicit v3 migration and read-only `cyber_v11_ctl shm check`.
- Wake sleeping coroutines at their earliest deadline and rotate ready peers of equal priority in Classic and Choreography.
- Serialize timer worker shutdown and restart. Dispatch group callbacks without allocating a ready vector or consuming undispatched one-shots.
- Add `Writer::PrepareLoan`, full-size probe acknowledgements, per-stream sequence accounting and planned-time control latency. The SHM gate defaults to complete delivery.
- Version the core SONAME, package native transport dependencies and install binding-dependent CLI tools only with Python support. Rebuild C++ consumers and follow the [upgrade and rollback guide](docs/RC2_ACCEPTANCE.md).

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
  - `ClockPublisher` / `ClockSubscriber` (`cyber/time/clock_sync.h`, `ZCK1` binary clock frames) and `cyber_recorder play --clock` simulation clock driving.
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
