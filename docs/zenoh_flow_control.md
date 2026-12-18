# Zenoh 流控与采样预览运维指南

本页覆盖原生 `zenoh-c 1.10.2` 插件的流控参数、重连、`CMP1` 采样预览以及 `cyber_monitor` 读取方式。插件 ABI 不变。

## 1. 配置与参数

分号 KV 由插件解析，`{` 开头的 JSON5 原样交给 `zenoh-c 1.10.2`，两者不要混写。

| KV 参数 | 默认值 | 范围 | 语义 |
| :--- | :--- | :--- | :--- |
| `monitor_preview` | 关闭 | `0` 或 `1` | 发布端显式开启预览，默认不发布任何预览帧 |
| `preview_ms` | `100` | `10..5000` | 消息驱动采样周期，周期内不重复发送预览 |
| `preview_bytes` | `256` | `1..4096` | 预览前缀字节上限 |
| `block_timeout_ms` | `1500` | `1..60000` | 每个可用批次关闭前的最长等待，映射到 `wait_before_close` |
| `reconnect_ms` | `1000` | `100..60000` | 重试间隔上限，`period_init_ms=min(500, reconnect_ms)` 并按 2 倍退避至此上限 |
| `bulk_threshold` | `65536` | `1..1073741824` | 首个数据包静态优先级分类阈值 |

静态优先级按每个 channel 的首个数据包大小是否达到 `bulk_threshold` 一次确定，后续消息不再动态改级，重连后仍保持该分类。同一 TCP 会话上的发布流共享链路发送队列与 QoS 拥塞资源，即使各 channel 使用不同优先级队列也共同受 TCP 共享瓶颈约束，某条流拥塞或慢读者会影响同一连接上的其他 channel，不提供每通道隔离。

`block_timeout_ms` 映射到 `wait_before_close`，仅限制发送队列每个可用批次关闭前的最长等待。默认 `1500ms` 用于避免大包突发时链路在首包期间被提前关闭；显式设置仍须满足 `1..60000` 范围。该参数不确认 flush 完成，也不构成每次 `Publish` 的时延上限或 SLA。拓扑发现与刷新流量使用 DROP 语义，背压下允许丢弃并由周期刷新收敛。

KV 配置还会设置 Zenoh 原生发送队列批次上限 `transport/link/tx/queue/size/data_low=12`、`transport/link/tx/queue/size/data_high=8`（Zenoh 1.10.2 每个优先级支持 `1..16` 批次），用于吸收一次 512KiB 突发及同时到达的小消息。增大批次队列会增加内存占用，且“入队成功”只表示本地缓冲接纳，不等于对端接收或端到端投递成功，仍需结合业务流控。JSON5 配置不受这些 KV 默认值影响。

## 2. CMP1 采样预览

`CMP1` 是独立的新增可选线协议。预览 key 为 `cyber/monitor/preview/v1/<normalized-channel>`，前导斜线去除且重复斜线折叠。

线格式为 `CMP1` 魔数、3 个小端 `uint64` 字段 `original_size`、`messages`、`total_bytes`，再加最多 4096 字节的 payload 前缀。`messages` 与 `total_bytes` 是自上一次预览以来的增量且包含本次采样包，预览订阅者消失时计数重置。payload 不超过 `preview_bytes` 时前缀包含完整 payload，超过时只保留截断前缀。预览 key 不会递归产生新的预览。

预览前缀可能包含敏感原文。`monitor_preview=1` 仅控制是否开启发布，不能脱敏或加密。ACL 需要将预览 key 与原始业务 topic 作为独立资源分别授权，只授权其一不会得到完整的监控能力。预览属于 best-effort 元数据，拥塞时可被丢弃，不保证每条预览到达。没有预览数据时也不会自动回退到 raw 读取。

## 3. 发布端与监控端配合

只有发布端在应用后端配置中显式设置 `monitor_preview=1` 才会产生预览帧，该配置仅放在发布端应用。示例中的应用发布端监听本机端口供监控端连接，用户业务发布端独立配置并运行。应用发布端 `Init` 配置示例。

```cpp
backend->Init(
    "mode=peer;multicast=0;shm=0;listen=tcp/127.0.0.1:7447;"
    "monitor_preview=1;preview_ms=100;preview_bytes=256");
```

监控端使用独立的 `--zenoh-preview` 订阅预览 key，其 `--zenoh-config` 通过 `connect` 连接到应用发布端监听端点，无需设置 `monitor_preview=1`。

```shell
export CYBER_ZENOH_PLUGIN_PATH="<path-to-libcyber_transport_zenoh.so>"
cyber_monitor --plugin "$CYBER_ZENOH_PLUGIN_PATH" \
  --zenoh-config "mode=peer;multicast=0;shm=0;connect=tcp/127.0.0.1:7447" \
  --zenoh-preview -c /perception/lidar
```

旧发布端若未显式开启 `monitor_preview=1`，`--zenoh-preview` 收不到预览且没有自动 raw 回退，需要启用发布端配置或去掉监控端 `--zenoh-preview` 改用 raw 读取。

启用 `--zenoh-preview` 时，发现前后端未知的 channel 按 Zenoh 预览 key 订阅，已明确为非 Zenoh 的 channel 仍走 raw。不带 `--zenoh-preview` 的 raw 模式直接订阅原始 channel，发布端采用 block 且读者较慢时仍可能阻塞发布端。`--max-preview-bytes` 控制监控端 UI 缓存上限，与发布端 `preview_bytes` 独立。

## 4. 投递与重连语义

`Publish` 返回成功、重试发送或连接恢复都不保证端到端投递成功，也不提供消息必达、恰好一次或重连期间不丢包的保证。预览本身是采样观测，不应作为业务数据源或精确计费依据。`block_timeout_ms` 限制每个可用批次的发送等待，`reconnect_ms` 只配置断线重试退避上限；重试首次等待为 `min(500ms, reconnect_ms)`，避免对陈旧对端过于频繁重连。`Shutdown` 会清理订阅与本地状态，快速重建后需重新建立订阅并确认会话可用。

## 5. 排查要点
1. 无预览数据时先确认发布端应用配置已设置 `monitor_preview=1`，再检查监控端 `--zenoh-preview`、通道名规范化与预览 key 的单独 ACL 授权。预览不会自动回退到 raw。
2. 统计与预期不符时检查采样周期、增量重置与 best-effort 丢弃。确认没有把截断前缀误认为完整业务消息。
3. 高延迟或大包抖动时检查 channel 首个数据包与 `bulk_threshold` 的静态分类，并注意同一 TCP 连接共享队列。不要把 `wait_before_close` 当作硬性时延保证。
4. raw 模式出现发布端阻塞时检查发布端拥塞控制与读者速度，慢读者在 block 配置下可能反压发布端。
5. 断线不恢复时检查客户端端点配置、`reconnect_ms` 范围与 JSON5 原生重试字段，同时确认对端监听是否恢复。
6. SHM 或 `Loan` 不可用时检查 `ulimit -l` 与 `shm_pool_mb`，必要时改用 `shm=0` 走 TCP 路径。

## 6. 拆分 TCP 会话

未配置新 key 时旧 KV 与 raw JSON5 单会话行为不变。配置解析 shim 拒绝拆分 key。

| KV 参数 | 语义 |
| :--- | :--- |
| `bulk_listen` / `bulk_connect` | 可选 bulk 会话，二选一 |
| `control_listen` / `control_connect` | 可选 control 会话，二选一 |
| `bulk_channel=/x` 可重复 | 发布端固定规范化 channel 到 bulk |
| `control_channel=/y` 可重复 | 发布端固定规范化 channel 到 control |

拆分要求 primary 显式配置 `listen` 或 `connect`，`mode` 仅支持 `peer` 或 `client` 且缺省 `peer`，client 禁止监听。只支持一个方向且每个启用会话一个端点，拆分端点方向必须与 primary 一致，不得混用 listen 与 connect。端点必须是合法的非空 `tcp/host:port` 或 `tls/host:port`，互不重复。畸形或重复端点、错误模式、无对应会话的 pin、冲突或空/通配 pin、保留 key pin 均被拒绝。pin 只决定发布端选路。

拆分会话自动关闭 multicast 与 gossip，显式 `multicast=1` 被拒绝。所有会话保持一致队列批次、`block_timeout_ms`、`reconnect_ms` 重试及 TLS/mTLS 配置，不允许明文降级。任一启用会话打开失败时 `Init` 失败并清理部分资源。ABI 不变。

发布端显式 `control_channel` 走 control。显式 `bulk_channel`，或启用 bulk 且规范化 channel 首包大小达到 `bulk_threshold`（默认 65536）时走 bulk。其余走 primary。分类按规范 key 在发布端生命周期内粘滞，`Loan` 同样适用且重连不重分类。不双发也不静默回退。

拓扑、RPC 与 `monitor_preview` 始终走 primary，直接发往保留预览 key 也如此。普通订阅监听全部已启用会话，不依赖发布端分类或 pin，保留 key 订阅仅走 primary。

peer 与 client 配置需匹配，启用集合、方向、队列、重试和 TLS/mTLS 一致。各会话共享网卡、内核、CPU 与物理瓶颈链路，pin 不保留带宽，也不提供隔离或 SLA。

仅连 primary 的 `cyber_monitor` 可用 `--zenoh-preview` 读取预览以及拓扑和 RPC。raw 模式只在已启用的 primary 会话上普通订阅，看不到仅走 bulk/control 的 channel 且不会自动回退，需为监控端配置相同拆分端点。

不要通过外部路由器互连 primary、bulk 与 control 平面。外部转发可能把 bulk 流量带回 primary 冲击拓扑、预览和 RPC，引入重复或环路，也无法保证两端设置一致与流量隔离。

## 7. TCP 延迟与队列观测工具

`tests/zenoh_tcp_latency.cc` 为 C++20 源码并链接 `libcyber`。以 CyberRT 构建目录 `$BUILD` 执行示例构建，如链接环境需要可按需保留这些依赖参数。

```shell
g++ -std=c++20 -O2 -pthread \
  -DCYBER_GLOG_WRITE_LEN_TYPE=int \
  -I. -I"$BUILD/generated" -isystem /usr/include/eigen3 \
  tests/zenoh_tcp_latency.cc \
  -L"$BUILD" -Wl,-rpath,"$BUILD" \
  -lcyber -lprotobuf -lglog -lgflags -latomic -ldl -lrt \
  -o "$BUILD/zenoh_tcp_latency"
```

```text
zenoh_tcp_latency peer|client <plugin_path> '<kv_config>' <seconds> [bulk_period_ms] [medium_period_ms]
```

`bulk_period_ms` 与 `medium_period_ms` 缺省为 1000 与 500，设 0 可关闭。程序以 50Hz 在 `/rt/probe` 与 `/rt/echo` 上做 256 字节 control 往返并固定两端 control pin，同时向 `/rt/peer/medium`、`/rt/client/medium` 发送 65536 字节，向 `/rt/peer/bulk`、`/rt/client/bulk` 发送 524288 字节。示例 `bulk_threshold=524288` 使 medium 走 primary，bulk 与 control 走显式 pin。peer 先启动约 2 秒，两端 `<seconds>` 都填 10，peer 结束后会自动多运行约 3 秒排空。核对 load sent 与对端 received，gap 只统计到最后收到的 seq。示例不构成时延或吞吐 SLA。

```shell
export CYBER_ZENOH_PLUGIN_PATH="<path-to-libcyber_transport_zenoh.so>"
PEER_CFG="mode=peer;multicast=0;shm=0;listen=tcp/127.0.0.1:7447;bulk_listen=tcp/127.0.0.1:7448;control_listen=tcp/127.0.0.1:7449;bulk_threshold=524288;control_channel=/rt/probe;control_channel=/rt/echo;bulk_channel=/rt/peer/bulk;bulk_channel=/rt/client/bulk"
CLIENT_CFG="mode=client;multicast=0;shm=0;connect=tcp/127.0.0.1:7447;bulk_connect=tcp/127.0.0.1:7448;control_connect=tcp/127.0.0.1:7449;bulk_threshold=524288;control_channel=/rt/probe;control_channel=/rt/echo;bulk_channel=/rt/peer/bulk;bulk_channel=/rt/client/bulk"
"$BUILD/zenoh_tcp_latency" peer   "$CYBER_ZENOH_PLUGIN_PATH" "$PEER_CFG"   10 1000 500 &
sleep 2
"$BUILD/zenoh_tcp_latency" client "$CYBER_ZENOH_PLUGIN_PATH" "$CLIENT_CFG" 10 1000 500
wait
```

`tests/zenoh_tcp_queues.py` 仅用 Python 标准库，直接以无 shell 参数调用 `ss -tinH`，并传入由已校验 IP 与端口生成的 `dst <ip> and ( dport = :p or ... )` 过滤器。只读取内核 TCP 元数据，不读取 payload。在客户端侧运行，`--peer-ip` 填对端监听 IP，回环用 `127.0.0.1`，`--ports` 填对端端口。

```shell
python3 tests/zenoh_tcp_queues.py \
  --peer-ip 127.0.0.1 --ports 7447 7448 7449 \
  --seconds 10 --interval 0.5
```

可选 `--json` 输出机器可读结果，`--ss` 指定 `ss` 路径，秒数与间隔必须为有限正数。统计 header 中 `Send-Q` 为 `send_q`，可选 `notsent` 字段为 `notsent`，内核 `rtt` 为毫秒，可用时累计重传取 `retrans:X/Y` 的 `Y`。每项报告样本数、缺失字段数、p95 与最大值。无连接的采样记为 `missing_samples`，缺失字段显示 `N/A`，均与 0 区分。

## 8. 拆分配置排查

1. `Init` 失败时检查 primary 方向、mode、端点协议与重复情况，以及 `multicast=1`、client 监听和 listen/connect 混用。
2. pin 报错时检查对应会话、规范化、空值、通配、冲突与保留 key。
3. raw 监控漏看大包 channel 时确认其是否走 bulk/control。primary-only 监控端只收到 primary 数据，预览仍在 primary。
4. 排查抖动时在客户端侧采样 `send_q`、`notsent`、RTT 与累计重传，缺失字段和缺失采样不是 0。各会话共享物理链路。
5. 接入外部路由器前评估 bulk 回灌 primary、重复环路和配置不一致风险。
