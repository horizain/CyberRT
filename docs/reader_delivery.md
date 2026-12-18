# 订阅端隔离投递与 TTL 使用指南

本页说明 CyberRT v11 的默认异步投递、DAG 过期检查与端到端验证方式。普通订阅无需配置，调用 `Node::CreateReader(channel, callback)` 即使用默认策略。

## 1. 默认投递行为

`ReaderConfig::delivery`、直接创建的 `Reader` 与 `NodeChannelImpl` 的角色重载都默认使用 `DeliveryOptions::ReaderDefaults()`，模式为 `kAuto`，容量为 64，`max_bytes` 为 16 MiB。低层 `DeliveryOptions{}` 仍为 `kInline` 且容量为 8，以保持传输 ABI。

- 实际回调默认异步执行，由 `kAuto` 映射为 `kIsolated` 的独立订阅队列承载，同一订阅按 FIFO 顺序回调。
- 待投递队列有界，Reader 默认 `capacity=64`、`max_bytes=16 MiB`，可容纳 10 至 20 条的常见突发，满载时淘汰最旧待投递消息并计入 `overflow`。
- 所有异步订阅共享一个线程池，工作线程数为 `hardware_concurrency` 限制在 `2..8`。单个回调超过 3 ms 记为慢回调，连续两次慢回调后该订阅自适应降级到慢队列。线程数不少于 2 时保留一个快工作线程只服务快队列，其余线程以公平交替方式服务快慢队列。降级生效前的前两次慢回调仍走快队列，若此时所有线程都被尚未识别的慢回调占用，新订阅回调仍可能等待。该机制只做过载隔离，不提供硬实时保证。
- 普通回调默认按易失语义启用 100 ms 队列过期，只使用 steady 时钟。`TRANSIENT_LOCAL` 与 `KEEP_ALL` 不启用隐式过期，也不对其他情形隐式施加源时钟 TTL，队列容量仍有界。
- 低层 `DeliveryOptions{}` 默认仍为 `kInline`，回调在投递入口同步执行，只有 Reader 默认值改为 `kAuto`。如需显式关闭默认异步，可设置 `config.delivery = DeliveryOptions{}`。
- `kLatest` 只保留最新待投递消息，覆盖 FIFO 顺序，不会中断正在执行的回调。
- `capacity` 范围为 `1..4096`，`max_bytes` 范围为 1 字节至 256 MiB。`kInline` 不允许设置 `max_queue_age_ms`，非零 `future_tolerance_ms` 或 `source_clock_offset_ns` 必须配合非零 `lifespan_ms`。

以下示例可直接随 CyberRT 头文件编译，只演示默认策略与统计，并返回 Reader 句柄。

```cpp
#include <memory>
#include <string>

#include "cyber/cyber.h"
#include "cyber/message/raw_message.h"
#include "cyber/node/node.h"
#include "cyber/node/reader.h"
#include "cyber/transport/backend/subscription_delivery.h"

std::shared_ptr<apollo::cyber::Reader<apollo::cyber::message::RawMessage>>
StartDefaultReader(apollo::cyber::Node* node, const std::string& channel,
                   const std::shared_ptr<
                       apollo::cyber::transport::DeliveryStats>& stats) {
  using apollo::cyber::ReaderConfig;
  using apollo::cyber::message::RawMessage;

  ReaderConfig config;
  config.channel_name = channel;
  config.delivery.stats = stats;
  return node->CreateReader<RawMessage>(
      config, [](const std::shared_ptr<RawMessage>& msg) {
        if (!msg) {
          return;
        }
      });
}
```

不需要统计时可直接使用 `node->CreateReader<RawMessage>(channel, callback)`。对尚未 `Init` 的 `Reader` 也可调用 `SetDeliveryOptions`。通过作用域路由创建的订阅可使用六参数 `SubscribeScoped(channel, callback, qos, event_cb, pinned_backend, delivery)`，取消使用 `UnsubscribeScoped(id)`。

路由到插件后端或 `local` 后端的订阅由 `SubscriptionDelivery` 执行投递策略。未路由的原始原生链路继续使用既有调度器与 `DataVisitor`，`kAuto` 不额外创建投递线程，显式非 `kAuto` 策略会被拒绝。`SubscriptionDelivery` 提供 `Create(options, callback)`、`Submit(data, size, info)` 与 `Stop()`，析构时会停止队列并等待在途回调结束。`subscription_delivery.h` 不依赖 `transport_backend.h`。

`stats` 可选且按订阅独立计数。`received`、`delivered`、`overflow`、`expired`、`dag_expired`、`invalid_time`、`oversize`、`cancelled`、`exceptions`、`pending`、`peak_pending`、`max_queue_ns` 与 `max_callback_ns` 均从 0 开始。`max_queue_ns` 也包含已过期条目。`expired` 统计投递入口与队列中的丢弃，`dag_expired` 单独统计 DAG `TryFetch` 发现的过期样本。

## 2. 组件 DAG 与 ReaderOption

实际运行模式下的 Component 把组件输入交给既有调度器，Reader 使用同步短内部派发写入 `DataVisitor`，不再为每个组件输入创建独立投递线程，组件回调沿用调度器的融合顺序。投递策略随 `StampSample` 携带在 `shared_ptr` 上进入 `DataVisitor`，`TryFetch` 对 1 至 4 个输入逐项检查，包括次输入，过期后继续尝试下一融合帧并计入 `dag_expired`。未经标记的样本保持原样。原生链路可通过 `VisitorConfig(id, size, policy)` 第三参数或 `DataVisitor<T>(id, size, policy)` 提供回退策略。

`cyber/proto/component_conf.proto` 的 `ReaderOption` 新增以下字段，默认均为 0。每个字段按对应 `readers` 条目设置。

- `max_queue_age_ms` 为主输入与次输入提供 steady 时钟排队年龄上限。主输入为易失且非 `KEEP_ALL` 时，省略该字段会默认使用 100 ms，`TRANSIENT_LOCAL` 与 `KEEP_ALL` 省略时为 0。次输入省略时为 0，即不加排队年龄限制，适合低频锁存状态。显式写入 0 会关闭主输入的自动默认值。
- `lifespan_ms` 按源端时间计算端到端 TTL，默认 0。
- `source_clock_offset_ns` 为接收端减发送端的有符号纳秒偏移，只在 `lifespan_ms` 非零时生效。
- `future_tolerance_ms` 容忍源时间轻微超前，只在 `lifespan_ms` 非零时生效。

不依赖时间同步时可只使用排队年龄。

```text
readers {
  channel: "/perception/state"
  max_queue_age_ms: 50
}
readers {
  channel: "/vehicle/chassis"
}
```

主输入省略 `max_queue_age_ms` 时默认 100 ms，显式写 `max_queue_age_ms: 0` 可关闭该默认值。次输入省略时为 0。使用源端时间 TTL 时需保证两端时钟同步，或显式配置 `source_clock_offset_ns`，同时按需设置 `future_tolerance_ms`。

```text
readers {
  channel: "/localization/pose"
  lifespan_ms: 200
  source_clock_offset_ns: -120000
  future_tolerance_ms: 5
}
```

非实际运行模式下组件沿用旧原生 blocker 同步路径，不启用新的投递策略。

## 3. TTL 与时钟语义

`lifespan_ms` 大于 0 时按源端时间计算 TTL，源时间为 `MessageInfo::send_time` 的 Unix 纳秒值加上有符号的 `source_clock_offset_ns`。偏移表示接收端减发送端的时钟差，单位纳秒。发布端在 `WriteToPlugin` 与 `WriteLoaned` 入口写入 Unix 纳秒时间戳。

时间戳缺失、非法、计算溢出或超过 `future_tolerance_ms` 时按失败关闭处理并计入 `invalid_time`。轻微超前但仍在容忍范围内的消息按年龄 0 处理。TTL 在入口与派发前各检查一次，派发前除使用初始年龄与 steady 排队耗时外，还会按当前墙上时钟拒绝已过期消息。`max_queue_age_ms` 仅使用 steady 时钟，适合未同步时钟的队列保护。

`StampSample` 会把样本时间与策略标记到共享指针上，跨融合阶段保留。`ingress_steady_ns` 为 0 时使用当前 steady 时间。`SampleExpired` 读取样本自身策略，没有自身时限时使用回退策略，并在 DAG 过期计数中累加 `dag_expired`。

TTL 边界是对 `Reader` 的原始派发与 DAG `TryFetch`，不涵盖后续任意业务代码的执行时间。跨机按源端时间判断 TTL 时需保证两端时钟同步，或仅使用 `max_queue_age_ms`。

## 4. 端到端验证

`cyber_delivery_stress` 目标默认不参与构建，可单独构建后运行。示例如下。

```shell
BUILD=build
cmake --build "$BUILD" --target cyber_delivery_stress -j"$(nproc)"
export CYBER_ZENOH_PLUGIN_PATH="<path-to-libcyber_transport_zenoh.so>"
PEER_CFG="mode=peer;multicast=0;shm=0;listen=tcp/127.0.0.1:7447;bulk_listen=tcp/127.0.0.1:7448;control_listen=tcp/127.0.0.1:7449;bulk_threshold=524288;control_channel=/p0/probe;control_channel=/p0/echo"
CLIENT_CFG="mode=client;multicast=0;shm=0;connect=tcp/127.0.0.1:7447;bulk_connect=tcp/127.0.0.1:7448;control_connect=tcp/127.0.0.1:7449;bulk_threshold=524288;control_channel=/p0/probe;control_channel=/p0/echo"
run_case() {
  "$BUILD/cyber_delivery_stress" peer "$CYBER_ZENOH_PLUGIN_PATH" "$PEER_CFG" 10 "$1" 60 0 0 0 &
  sleep 2
  "$BUILD/cyber_delivery_stress" client "$CYBER_ZENOH_PLUGIN_PATH" "$CLIENT_CFG" 10 "$1" 60 0 0 0
  wait
}
run_case auto
run_case inline
run_case isolated
run_case latest
```

命令行格式为 `peer|client plugin_path kv_config seconds inline|isolated|latest|auto slow_ms [lifespan_ms=0] [receiver_minus_sender_ns=0] [queue_ms=0] [dag_stall_ms=0]`。两端 `seconds` 与其余参数相同，先启动 peer 再启动 client，例如等待 2 秒。程序以 50Hz 在 `/p0/probe` 与 `/p0/echo` 之间发送 256 字节 control 往返，同时以 2Hz 发送 64KiB 到 `/p0/medium`，每 2 秒发送 512KiB 到 `/p0/bulk`。示例用 3 个回环 TCP 端口拆分 primary、bulk 与 control 会话，并将 `/p0/probe` 与 `/p0/echo` 固定到 control，`bulk_threshold=524288` 使 64KiB 消息走 primary、512KiB 消息走 bulk。

`auto` 基线在两端的慢订阅与快订阅都使用 Reader 默认值，仅附加统计，不显式设置模式、容量或队列配置，例如 `auto 60 0 0 0 0`。非零 `lifespan_ms` 或 `queue_ms` 会在保持 `auto` 的前提下覆盖 TTL 或队列年龄。`inline 60` 是刻意设置的负基线，用于对比 `auto`、`isolated 60` 与 `latest 60`。

只有慢订阅跟随命令行选择的模式，快订阅在 `auto` 下同样使用 Reader 默认 `kAuto`，其他模式固定使用 `kIsolated`，并走 `component_input` 与调度器 CRoutine。`dag_stall_ms` 为故障注入参数，例如两端都传入 `auto 60 0 0 0 500` 会让快回调在第一个测量阶段回调内睡眠一次，使后续排队样本在 DAG 中过期并体现在 `dag_expired`、`fast_missed_periods` 与客户端缺包。启用该注入时快订阅的 visitor 队列深度使用 64 以容纳排队样本，默认 `auto` 不调整该深度。

输出包含 `ROLE` 状态、`STATS` 计数、`PROBE` 往返与 `LOAD` 收发统计。客户端 `PROBE sent` 只统计测量阶段发送，`received` 只统计本地测量阶段去重后的回包，均不含握手与 warmup。peer 的 `STATS` 与 `PROBE` 包含握手与 warmup。`LOAD` 需按消息大小分别核对，客户端 `PROBE missing` 非零会报告 `probe_missing` 失败。peer `PROBE` 的 `callback_gap_periods` 由接收侧回调间隔估算，包含网络与调度影响，并不等于精确的 scheduler miss 计数。示例用于功能与压力验证，不构成时延或吞吐 SLA。

## 5. 限制与注意事项

- 启用 `kIsolated` 与 `kAuto` 的异步订阅共享 2 至 8 个工作线程，慢订阅降级机制只做过载隔离，不保证硬实时。慢回调在降级前可能占用普通线程，全部线程阻塞时新回调会等待。
- 丢弃不只发生在待投递队列，`expired` 与 `invalid_time` 可在入口拒绝，`oversize` 在入队前拒绝，队列淘汰不会中断正在执行的回调。
- 启用策略后的回调异常会被捕获并计入 `exceptions`。
- `Stop` 与析构可能等待已经运行中的回调结束。
- 同一通道上的遗留 `kInline` 订阅仍会阻塞该通道输入，慢消费者可使用默认 `kAuto` 或显式启用 `kIsolated`。
- 原始 `DataVisitor` 未携带样本标记时只按回退策略检查，普通原生路径的 `kAuto` 仍由既有调度器派发。
- TTL 只检查到 `Reader` 原始派发与 DAG `TryFetch` 之前，不检查派发后的用户代码。
- 跨机使用 `lifespan_ms` 时需同步时钟或配置 `source_clock_offset_ns`，仅使用 `max_queue_age_ms` 时只依赖 steady 时钟。
- control 链路沿用易失语义，不提供可靠必达保证。
