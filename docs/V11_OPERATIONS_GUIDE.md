# CyberRT V11 运维与工业部署指南 (`v11.0.0`)

从旧版升级前请先核对 [RC2 安装、协议迁移、回退和验收](RC2_ACCEPTANCE.md)。新版工具支持离线执行 `cyber_v11_ctl --json shm check`。

本手册面向机器人车载计算平台（x86_64 / ARM64 `aarch64`）与边缘计算节点的系统集成、安全运维、实时诊断与故障排障，所有命令、环境变量与接口契约均以 `v11-dev` 源码实现为准。

---

## 1. 构建、安装与下游集成 (`find_package(CyberRT)`)

### 1.1 推荐构建模式

| 模式 | CMake 配置 | 适用场景 | 核心产物 |
| :--- | :--- | :--- | :--- |
| **边缘零 DDS + 原生插件** | `-DCYBER_ENABLE_DDS=OFF -DCYBER_ENABLE_ZENOH=ON -DCYBER_ENABLE_ICEORYX2=ON` | 车载工控机（同机 `iceoryx2` 零拷贝 + 跨机 `zenoh`） | `libcyber.so`（零 FastDDS）、`libcyber_transport_zenoh.so`、`libcyber_transport_iceoryx2.so` |
| **标准兼容模式** | `cmake --preset default` | 需兼容 Apollo v10 FastDDS 节点 | `libcyber.so`（含 `CYBER_ENABLE_DDS=1`） |
| **ARM64 交叉编译** | `cmake --preset arm64-cross` | RK3588 / Orin 等 `aarch64` 边缘板卡 | 宿主机 `protoc` + 目标机 `libcyber.so` |

### 1.2 系统安装与环境变量

完成构建（例如 `cmake -S . -B build/edge-plugins -DCYBER_ENABLE_DDS=OFF -DCYBER_ENABLE_ZENOH=ON -DCYBER_ENABLE_ICEORYX2=ON ... && cmake --build build/edge-plugins -j$(nproc)`）后执行安装：

```shell
cmake --install build/edge-plugins --prefix /opt/cyberrt-v11
```

安装目录布局（其中 `lib/` 遵循 `GNUInstallDirs` 的 `CMAKE_INSTALL_LIBDIR`，在 RHEL/Fedora 等发行版上可能为 `lib64/`）：
- `include/cyber/` 与 `include/modules/`：全部 V11 C++20 头文件及 `.pb.h`
- `lib/libcyber.so`、`lib/libcyber_proto.a`
- `lib/cyber/plugins/libcyber_transport_{zenoh,iceoryx2}.so`
- `lib/cmake/CyberRT/CyberRTConfig.cmake` 与 `lib/cmake/cyber/cyber-config.cmake`
- `lib/pkgconfig/cyber.pc`（基于 `${pcfiledir}` 可重定位）
- `bin/`：`cyber_v11_ctl`（`CYBER_BUILD_TOOLS=ON` 或 `CYBER_BUILD_TESTS=ON` 时安装）；`cyber_monitor`、`cyber_recorder`、`mainboard` 等需启用 `CYBER_BUILD_TOOLS=ON`
- `share/conf/cyber.pb.conf`（运行时须通过 `CYBER_PATH=/opt/cyberrt-v11/share` 指向其父目录）

运行时环境变量配置：
```shell
export CYBER_PATH=/opt/cyberrt-v11/share
export PATH=/opt/cyberrt-v11/bin:$PATH
export LD_LIBRARY_PATH=/opt/cyberrt-v11/lib:$LD_LIBRARY_PATH
export CYBER_ZENOH_PLUGIN_PATH=/opt/cyberrt-v11/lib/cyber/plugins/libcyber_transport_zenoh.so
```
> 也可直接执行 `source /opt/cyberrt-v11/setup.bash` 或 `source /opt/cyberrt-v11/setup.zsh` 自动初始化上述环境与 `CYBER_ZENOH_PLUGIN_PATH`（已兼容 `CYBER_BUILD_TOOLS=OFF` 极简安装与多架构 `CMAKE_INSTALL_LIBDIR`）。

### 1.3 下游 CMake 工程接入

下游工程无需手动设置 `CMAKE_CXX_STANDARD`，链接 `CyberRT::cyber` 会自动继承 `cxx_std_20`：

```cmake
cmake_minimum_required(VERSION 3.16)
project(my_robot_app LANGUAGES CXX)

find_package(CyberRT 11.0 REQUIRED COMPONENTS core record proto)
add_executable(my_node main.cc)
target_link_libraries(my_node PRIVATE CyberRT::cyber)
```

使用 `pkg-config` 编译验证：
```shell
export PKG_CONFIG_PATH=/opt/cyberrt-v11/lib/pkgconfig
g++ main.cc $(pkg-config --cflags --libs cyber) -o my_node
```

---

## 2. 传输路由与 QoS 策略 (`HybridTransportRouter` & ABI v6)

- **混合路由**：同机控制环路（如 `/ctrl/*`）路由至 `iceoryx2` 零拷贝共享内存（推荐配置 `spin_us=50` 以抑制尾延迟），跨机遥测与云边通信路由至 `zenoh`。
- **QoS 契约（自 ABI v4 引入）**：支持 `QosReliability`（`kReliable` / `kBestEffort`）、`QosDurability`（`kVolatile` / `kTransientLocal` 锁存缓存）、`depth`（历史深度）与 `deadline_ms` / `liveliness_lease_ms` 契约透传。
- **Zenoh `RLIMIT_MEMLOCK` 注意事项**：容器或受限环境下若 `ulimit -l < 32 MiB`，建议在 Zenoh 配置中使用 `shm=0` 回退至零丢包 TCP；实体工控机配置 `ulimit -l unlimited` 后可开启 `shm=1`。

需要单独约束控制回调的应用，请先阅读 [RC2 控制 Reader 的独占投递与校验](RC2_ACCEPTANCE.md#控制-reader-的独占投递与校验)。新增的 C++ 投递配置和统计字段要求重编依赖应用。接收线程、回调线程与原生 SHM 调度器分别设置。

### 2.1 POSIX 共享内存的冷启动与接收长尾

默认按需映射数据页。新建共享段时仅批量准备 State 和 Block 元数据，扩容仍按通道互斥。零超时写入会尝试获取可用块，首次映射和扩容仍有系统调用开销。

对固定尺寸的 `ShmLoanChannel<T>`，可在收发两端用 `InitPrefaulted(max_bytes, notifier_name)` 代替 `Init(notifier_name)`。例如 64 KiB 的帧可给初始映射设置 24 MiB 上限。预算覆盖全部槽位、元数据和 Arena，同一段由多个进程共享。预算不足、已有段过大或底层预分配失败时返回 `false`，调用方应检查返回值。初始化提前分配共享内存并请求内核建立页表，页面没有锁定。其他进程后续扩容时，新映射仍按需触页。

线程调度需要单独设置。先观察接收线程的 `/proc/<pid>/task/<tid>/schedstat` 第二列增量，确认慢帧期间是否有明显的可运行排队时间。

- `ShmDispatcher` 使用调度配置中的 `shm_disp`。两个示例配置使用 `SCHED_RR`、优先级 1，未指定绑核。
- 直接调用 `ShmLoanChannel<T>::Take` 的线程由应用创建。可在专用接收线程进入循环前调用 `apollo::cyber::scheduler::SetSchedPolicy(&receiver, "SCHED_RR", 1)`，其中 `receiver` 是已启动、等待放行的 `std::thread`。检查返回值及线程实际策略。权限不足时保留普通调度，并记录降级。不要在实时接收线程中执行推理、磁盘写入或无界忙等。

两类负载的接收配置应分别验证。

- 周期流可使用前述低优先级 `SCHED_RR` 配合阻塞式 `Take(timeout_ms)`。持续满载的实时轮询会耗尽内核的实时调度配额，产生长时间停顿。
- 不限速突发流可在专用 `SCHED_OTHER` 接收线程使用 `TakeWithSpin(timeout_ms, 15)`，先轮询最多 15 µs，再进入原有 futex 等待。单次轮询上限为 50 µs，计入总超时。零超时不会增加轮询。建议先保持默认 nice 值。RK3588S 的等工作量压测中，单独把接收线程提高到 nice -20 会延长后台扩容的完成时间。

两种接收接口都不会自行提权、改变绑核或调度策略。轮询会增加 CPU 占用，保留默认 `Take` 即可关闭。

验收时分别记录每轮 P99.9、最大值、实际收发帧数、序号及内容校验、过期通知和后台扩容次数。核对发布速率和不限速吞吐，避免因后台工作量变少而低估长尾。

---

## 3. 安全访问控制 (ACL `SecurityPolicy`) 与 Zenoh TLS/mTLS

CyberRT V11 提供面向 Topic / RPC / Parameter 的路径通配符（`*` 单段、`**` 多段）与显式 `deny` 优先的轻量级 ACL 引擎（`cyber/transport/security/security_policy.h`）。

### 3.1 策略文件示例 (`security_acl.conf`)

```text
enforce = true
default_role = perception_node

allow perception_node topic * /sensor/**
allow perception_node topic * /clock
allow perception_node topic * /cyber/**
allow perception_node rpc * /cyber/**
allow perception_node param read /perception/**
deny  perception_node topic pub /ctrl/emergency_stop
```

节点进程可通过环境变量启用策略：
- `CYBER_SECURITY_POLICY=/path/to/security_acl.conf`（也支持 `inline:<spec>` 内联规则）
- `CYBER_SECURITY_ENFORCE=true`（强制开启拦截）
- `CYBER_SECURITY_ROLE=<role_name>`（覆盖策略中的 `default_role`）

### 3.2 Zenoh 传输层 TLS / mTLS

跨机或不受信网络下，可在 `--zenoh-config`（或插件配置字符串）中启用 TLS / 双向 mTLS 加密认证：
```text
mode=peer;multicast=0;shm=0;connect=tls/192.168.1.10:7447;tls=1;mtls=1;ca=/etc/cyber/ca.pem;cert=/etc/cyber/node.crt;key=/etc/cyber/node.key
```

### 3.3 离线预检 (`cyber_v11_ctl security check`)

无策略文件时 `security check` 采用 **fail-closed** 策略拒绝放行，必须显式传入 `--security-policy`（或 `CYBER_SECURITY_POLICY`）：

```shell
cyber_v11_ctl --security-policy ./security_acl.conf \
  security check perception_node topic pub /ctrl/emergency_stop
```

---

## 4. 生命周期控制面与看门狗 (`cyber_v11_ctl`)

`cyber_v11_ctl` 是零 DDS 的统一诊断与控制 CLI（支持 `--json` 机器可读输出，适用于自动化运维脚本）。运行前请确保已设置 `CYBER_ZENOH_PLUGIN_PATH` 或通过 `--plugin` 指定 `libcyber_transport_zenoh.so`。

### 4.1 节点状态机管理 (`LifecycleNode`)

标准状态机：`Unconfigured` → (`configure`) → `Inactive` → (`activate`) → `Active` → (`deactivate` / `cleanup` / `shutdown`)。

```shell
# 查询节点当前状态
cyber_v11_ctl --plugin /opt/cyberrt-v11/lib/cyber/plugins/libcyber_transport_zenoh.so \
  lifecycle get e2e_fusion_node --json

# 触发状态迁移
cyber_v11_ctl lifecycle set e2e_fusion_node configure
cyber_v11_ctl lifecycle set e2e_fusion_node activate
```

### 4.2 在线健康监控 (`V11Watchdog`)

```shell
# 持续订阅 /cyber/health/heartbeat (ZHB1 心跳帧与 lifecycle_state；Ctrl+C 退出，--count N 限定采样次数)
cyber_v11_ctl health watch --json
cyber_v11_ctl health watch e2e_fusion_node --count 10 --stale-ms 1500  # 仅对已观测到心跳的节点在 1x/2x 超时后输出 STALE/DEAD
```

`V11Watchdog` 内部维护四级健康状态与回调：`kHealthy` → `kSuspect` → `kDegraded`（`SetOnDegrade`）→ `kDead`（`SetOnDead` + 按指数退避窗口触发 `SetOnRestart`）→ 恢复（`SetOnRecover`）；聚合后的节点状态由 `V11MetricsExporter` 通过 `/metrics` 与 `/healthz` 对外暴露。

---

## 5. 可观测性与 Prometheus / HTTP 端点 (`V11MetricsExporter`)

`V11MetricsExporter`（`cyber/statistics/metrics_exporter.h`）在独立单线程 POSIX Socket 上暴露以下只读 HTTP 端点（默认绑定 `127.0.0.1:9090`）：

| 端点 | HTTP 状态码 | 用途与核心内容 |
| :--- | :--- | :--- |
| `GET /metrics` | `200 OK` | Prometheus 文本格式：看门狗健康度（`cyber_watchdog_node_health`、`cyber_watchdog_heartbeats_total`）、ACL 计数（`cyber_security_acl_denied_total`、`cyber_security_acl_denied_by_resource_total`）、仿真时钟（`cyber_v11_clock_sync_received_frames`）及自定义指标（如 `sync.GetStats().ExportPrometheus(...)`） |
| `GET /healthz` | `200 OK` / `503 Service Unavailable` | JSON 聚合健康检查；任一注册节点进入 `kDegraded` 或 `kDead` 时立即返回 `503`（可直接对接 Kubernetes / systemd 探针） |
| `GET /topology` | `200 OK` | JSON 节点拓扑快照（`host_name`、`pid`、`timestamp_ns`、节点名、`writers`、`readers`、`services`、`clients`、`channel_backends`） |

### 5.1 运行时治理环境变量与 `RtTimerGroup` 后端

`mainboard`（及调用 `RuntimeGovernance::Instance()->StartFromEnv(...)` 的节点进程）支持零代码侵入按环境变量一键启用可观测性、看门狗、心跳、生命周期状态机与实时定时器后端（默认全部关闭，保持零开销）：

| 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `CYBER_METRICS_PORT` | 未启用 | 启用 `V11MetricsExporter` HTTP 服务监听端口（`0` 表示内核分配临时端口，支持多客户端非阻塞 `poll()` 复用） |
| `CYBER_METRICS_BIND` | `127.0.0.1` | `V11MetricsExporter` 绑定地址 |
| `CYBER_WATCHDOG_ENABLE` | `false` | 启用进程内 `V11Watchdog` 并将健康状态聚合到 `/healthz` 与 `/metrics` |
| `CYBER_WATCHDOG_TICK_MS` | `25` | `V11Watchdog` 检测周期（ms，范围 `5..5000`） |
| `CYBER_HEARTBEAT_ENABLE` | 随 `CYBER_HEARTBEAT_NODE` | 启用 `HeartbeatEmitter` 周期上报 `ZHB1` 心跳 |
| `CYBER_HEARTBEAT_NODE` | 进程名 | 心跳上报节点名（显式设置时默认自动开启心跳） |
| `CYBER_HEARTBEAT_INTERVAL_MS` | `100` | 心跳上报周期（ms，范围 `10..60000`） |
| `CYBER_LIFECYCLE_ENABLE` | `false` | 启用 `LifecycleNode` 控制面并在 `/metrics` 暴露 `cyber_v11_lifecycle_state` |
| `CYBER_LIFECYCLE_AUTO_ACTIVATE` | `true` | `mainboard` 模块加载就绪后自动迁移至 `ACTIVE` |
| `CYBER_TIMER_BACKEND` | `default` | 设为 `rt` 时 `TimerComponent` 切换至 `RtTimerGroup`（`timerfd + CLOCK_MONOTONIC`）并在 `/metrics` 暴露 `cyber_rt_timer_*` |

启动 `V11MetricsExporter` 时会自动挂载当前生效的 `SecurityPolicy`（暴露 `cyber_security_acl_*` 指标）以及完整拓扑快照（含 `timestamp_ns`、`writers`、`readers`、`services`、`clients`、`channel_backends`）。可通过 `cyber_v11_ctl gov` 直接离线/在线探测 HTTP 治理端点（无需加载传输插件）：

```shell
# 查询聚合健康状态（支持 --json 与 --timeout-ms）
cyber_v11_ctl gov healthz --endpoint 127.0.0.1:9090 --json

# 拉取 Prometheus 原始指标并按前缀过滤
cyber_v11_ctl gov metrics --endpoint 127.0.0.1:9090 --filter cyber_delivery_

# 查询节点拓扑与通道传输后端映射
cyber_v11_ctl gov topology --endpoint 127.0.0.1:9090 --json
```

---

## 6. 多传感器同步与仿真时钟回放

### 6.1 零 DDS MCAP 黑匣子录制与 Foxglove 互操作

```shell
# 零 DDS 直接录制为 MCAP v0（支持 zstd / lz4 / none）
cyber_recorder record --mcap -z zstd -o run.mcap -a \
  --plugin /opt/cyberrt-v11/lib/cyber/plugins/libcyber_transport_zenoh.so

# 查看 MCAP 统计、Topic 与 Schema 信息（注意直接传入位置参数，勿加 -f）
cyber_recorder info run.mcap

# 历史 .record 转为 MCAP v0（自动生成拓扑序 FileDescriptorSet，兼容 Foxglove Studio）
cyber_recorder convert -f input.record -o output.mcap -z zstd
```

C++ API 中可通过 `V11McapRecordOptions::channel_message_types` 或 `McapWriter::AddProtobufSchema<MessageT>()` 嵌入自包含的 `FileDescriptorSet`（`encoding="protobuf"`）。

### 6.2 仿真时钟回放 (`--clock`) 与多流同步

```shell
# 回放 MCAP 并以 100 Hz 发布 ZCK1 仿真时钟到 /clock
cyber_recorder play -f run.mcap --zero-dds -r 1.0 --clock --clock-hz 100 --clock-channel /clock \
  --plugin /opt/cyberrt-v11/lib/cyber/plugins/libcyber_transport_zenoh.so
```

节点侧可通过 `ClockSubscriber`（`cyber/time/clock_sync.h`）驱动 `Clock::Instance()` 进入 `ClockMode::MODE_MOCK`（通过 `GlobalMockClockLease` 管理租约），并与 `ExactTimeSynchronizer` / `ApproximateTimeSynchronizer`（`cyber/data/message_synchronizer.h`）联动完成相机/激光雷达/IMU 帧对齐。

---

## 7. Apollo v10 / RC → `v11.0.0` 升级迁移要点

1. **构建基线升级**：最低要求 C++20 编译器与 CMake 3.22+；下游工程通过 `find_package(CyberRT 11.0 REQUIRED COMPONENTS core record proto)` 接入 `CyberRT::cyber`。
2. **零 DDS 边缘模式**：显式配置 `CYBER_ENABLE_DDS=OFF` 构建时，跨进程通信需加载 `libcyber_transport_zenoh.so` 或 `libcyber_transport_iceoryx2.so`（通过 `--plugin` 或 `CYBER_ZENOH_PLUGIN_PATH`）。
3. **默认运行时行为变更**：默认启用 `FutexNotifier` + `PosixSegment` 与 `CLOCK_MONOTONIC` `RtTimer`；默认关闭 1 GB `ProtobufArenaManager` 预分配；`CYBER_BUILD_PYTHON` 默认为 `OFF`，原 Python CLI（`cyber_channel`/`cyber_node`/`cyber_service`）在零 DDS 模式下由 `cyber_v11_ctl` 与 `cyber_monitor` 替代。
4. **SHM 头部 `CYBRSHM2` v2 与 C++ 公共结构体 ABI 重编要求**：`v11.0.0` 已移除 `State`/`Block` 虚析构并引入 `CYBRSHM2` v2 校验，同时调整了 `ReaderConfig`/`DeliveryOptions`/`DeliveryStats` 布局。升级前须停止旧版进程并清理旧 `/dev/shm/cyber_shm_*`，核心、插件与业务应用须使用同一套头文件全量重编并成组切换。
5. **治理控制面 ACL 与 MCAP 断电恢复**：启用 `enforce = true` 严格 ACL 时，需按需放行 `/cyber/health/heartbeat`（Topic pub/sub）与 `/cyber/lifecycle/**`（RPC serve/call）。MCAP 录制默认在 `Close()` 时执行 `fsync`（可选 `fsync_on_chunk = true`），对异常断电截断的 `.mcap` 文件可在 `McapReadOptions` 中启用 `allow_truncated_recovery = true` 顺序恢复完整 Chunk。

---

## 8. 常见故障排障清单

1. **下游程序启动报 `File [/apollo/cyber/conf/cyber.pb.conf] does not exist!`**
   - 原因：未设置 `CYBER_PATH`。
   - 处理：执行 `export CYBER_PATH=/opt/cyberrt-v11/share` 或 `source /opt/cyberrt-v11/setup.bash`。
2. **`cyber_v11_ctl` / `cyber_monitor` / `cyber_recorder` 无法发现跨进程节点或 Topic**
   - 检查 `--plugin` 或 `CYBER_ZENOH_PLUGIN_PATH` 是否指向有效的 `libcyber_transport_zenoh.so`（安装路径通常在 `lib/cyber/plugins/` 下，不在默认 `LD_LIBRARY_PATH` 中）。
   - 检查 `--zenoh-config`（默认 `mode=peer;multicast=1;shm=0`）：若宿主机/容器禁用 UDP 组播，改为 `mode=peer;multicast=0;shm=0;connect=tcp/127.0.0.1:7447`。
3. **ACL 策略生效后消息发送静默失败**
   - 使用 `cyber_v11_ctl --security-policy <path> security check <role> topic pub <topic>` 校验规则匹配，注意显式 `deny` 优先级高于 `allow`，且 `enforce = true` 时默认拒绝未命中规则。
4. **Tokio / Zenoh 插件进程退出时发生异常**
   - 确保所有 `TransportBackendPtr`、订阅句柄与 `V11Watchdog` / `LifecycleNode` 在调用 `TransportRegistry::Instance()->UnloadAllPlugins()` 之前析构。

---

## 9. `cyber_monitor` 运行与 POD 预览说明

跨进程发现需加载传输插件，按需启用 Zenoh 采样预览
```shell
cyber_monitor --plugin /opt/cyberrt-v11/lib/cyber/plugins/libcyber_transport_zenoh.so
cyber_monitor --plugin /opt/cyberrt-v11/lib/cyber/plugins/libcyber_transport_zenoh.so --zenoh-preview
```

- POD1 帧头包含 magic `0x504F4431`、声明版本、type_hash、字节序标志、负载大小与偏移及 `reserved` 字段。对可反射类型，`reserved` 携带按版本、结构体大小与对齐及字段名、类型、偏移、尺寸等计算的布局指纹，必须与 Schema 精确一致。
- 旧帧 `reserved=0` 保留尽力而为的兼容解码。不可反射类型的 `reserved=UINT64_MAX` 表示布局未知，monitor 拒绝套用结构化 Schema 并回退原始十六进制显示。
- 新旧帧混用时，同类型存在多个布局且收到 `reserved=0` 旧帧会触发歧义冲突，monitor 拒绝结构化解析并显示十六进制回退。
- 布局变更的升级条件：必须随布局变化提升声明版本，即使两个不可反射类型同名同尺寸，也要靠版本区分不兼容变更；已部署的旧发送端写 `reserved=0`，无法追溯判断其是否为 opaque 类型，建议先升级接收端并随布局变化升版本。
- Schema 按 type 与 layout 精确注册和查找，并校验版本与负载尺寸。远程查找先尝试精确布局服务，失败后回退旧类型服务，不兼容 Schema 按冲突拒绝。
- 外部内存预览按捕获长度和原始长度校验有效性。POD1 封装描述符只需 `payload_offset` 加 `payload_size` 范围落在已捕获数据内，尾部对齐填充可被截断。无头旧版 192 字节描述符要求完整原始帧。
- 数值数组仅在完整捕获且元素数大于 4 时显示 min、max、mean 统计，整型按 64 位值域取值并用 128 位累加求均值以避免溢出。
- 字段搜索 `/` 匹配路径、字段名和类型文本，命中嵌套结构体类型时会展示其子字段。

### 9.1 POD 数值趋势与离线解码

`cyber_monitor` 结构化详情中选中数值标量字段按 `g` 进入趋势视图。`[` 与 `]` 平移时间窗并切换到 `HISTORY`，`+` 与 `-` 缩放窗口，`End` 恢复 `LIVE` 跟随最新采样，`p` 暂停或恢复预览采样，`Esc` 或 `g` 返回字段详情并停止跟踪。趋势按预览采样节奏保留最近 4096 点，只跟踪当前选中字段，切换字段或遇到布局变化时不会混入旧布局数据。当尾部对齐预览被截断时，只要选中数值字段本身字节完整即可继续追踪，无效值或不完整采样会跳过。

MCAP 录制会为可解析 POD 消息嵌入 `cyber.pod.schema.v1` Schema，Channel 保持原 topic 并使用 `cyber.pod.v1` 编码，payload 仍为原始 POD1 帧。`cyber_recorder decode` 纯离线读取文件内 Schema 与数据，不启动网络或传输插件，默认 `text` 格式，支持 `text`、`csv` 与 `plot`；`text` 未指定 `--field` 时默认输出字段摘要，数组保持折叠不全量展开，指定后输出单个数值字段。旧 `.record` 与缺少 Schema 描述的 MCAP 从本地 Schema 缓存读取，或通过 `--schema FILE.json` 指定。`OPAQUE` 布局与不兼容布局按冲突拒绝，不做猜测，`--begin-ns` 与 `--end-ns` 按 `log_time_ns` 闭区间过滤。

```shell
# 文本查看 /review/imu 的 pos.x 并按时间范围过滤
cyber_recorder decode -f run.mcap -c /review/imu --field pos.x --begin-ns 1700000000000000000 --end-ns 1700000005000000000

# 导出 CSV，列固定为 log_time_ns,publish_time_ns,topic,field,value
cyber_recorder decode -f run.mcap -c /review/imu --field pos.x --format csv > imu_pos.csv

# 绘制数组元素字段趋势，plot 仅支持单通道字段
cyber_recorder decode -f run.record -c /review/imu --field 'ranges[3]' --format plot
```

`--format csv` 必须提供 `--field`，`-c` 可选（省略时处理全部通道）；`--format plot` 必须同时提供 `-c` 与 `--field`。`plot` 保留最近 4096 点，`--limit N` 限制解码条数，无解码数据或存在解码失败时返回非零退出码。

### 9.2 POD 反射完整性、手工布局与缓存

- 自动反射完整性要求根类型启用自动反射时，嵌套结构体成员和数组必须递归完整且不超过 32 维。否则布局不完整，布局指纹为 0。写帧、分发、数值解析、解码校验和 Schema 注册与 JSON 序列化都会拒绝。不完整子结构只保留外层字段用于诊断。
- 手工布局适用于非聚合、禁用反射、超过 64 个直接字段或不完整类型。可通过 `CYBER_POD_SCHEMA_CUSTOMIZE` 提供完整字段描述。构建时统一校验并计算有效布局指纹。结果只缓存一次，供发送头、接收校验、动态描述和数值解析共用，不逐帧重建。校验失败按不可用处理并拒绝发送和分发。
- 合法顶层 `OPAQUE` 类型仍按原版本进行 typed 发送和接收。自动反射根类型存在嵌套不完整时不能发送或接收。业务类型接收按类型和版本规则判断。工具按描述解析时，`reserved=0` 只在已知完整 Schema 时兼容。
- 旧 `OPAQUE` 帧不能与新手工布局互认。建议两端同时升级，布局或指纹变化时同步提升顶层版本。不要假设滚动升级无损。历史原始帧需另行按旧结构核对。
- 数组维数上限统一为 32，`pod_reflect::kMaxPodArrayDimensions` 即该值。9 维可自动反射、JSON 往返、消息帧读写和数值路径解析。33 维在反射、Schema 校验、注册、JSON 和消息帧发送处拒绝。
- 本地 Schema 缓存按 `(type_hash, layout_hash)` 校验精确文件内容。过期或不匹配文件会重写或拒绝，同时维护 `_latest.json` 回退。重复注册幂等。权限导致写入失败时保留进程内注册和已有正确缓存。
