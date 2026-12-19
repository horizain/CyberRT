# v11.0.0 RC2 安装、迁移和验收

本文针对 Linux Edge 配置。核心使用 C++20，原生插件使用 iceoryx2 和 Zenoh。发布候选包标为 `11.0.0-rc2`，Debian 版本为 `11.0.0~rc2`。CMake 项目版本仍为 `11.0.0`。稳定版构建可显式传入 `-DCYBER_PACKAGE_PRERELEASE=`，打包维护者可通过 `CPACK_PACKAGE_CONTACT` 指定。

## 构建和检查产物

在仓库根目录运行。将两个 SDK 路径替换为本机安装前缀，确认配置日志同时含有 `linked against zenohc` 和 `linked against iceoryx2-cxx`。缺少 SDK 时构建系统会选择测试替身，不能用于真实跨进程验收。

```bash
b=build/rc2
cmake -S . -B "$b" -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH="/opt/zenohc;/opt/iceoryx2" \
  -DCYBER_ENABLE_DDS=OFF -DCYBER_ENABLE_ICEORYX2=ON -DCYBER_ENABLE_ZENOH=ON \
  -DCYBER_BUILD_PYTHON=OFF -DCYBER_BUILD_TESTS=ON -DCYBER_BUILD_TOOLS=ON \
  -DCYBER_BUILD_BENCHMARK=ON -DCYBER_BUILD_EXAMPLES=OFF
cmake --build "$b" --parallel 8
ctest --test-dir "$b" --output-on-failure
(cd "$b" && cpack -G DEB && cpack -G TGZ)
pkg=$(find "$b/packages" -maxdepth 1 -name 'libcyber_*-rc2_*.deb' -print -quit)
dpkg-deb -f "$pkg" Package Version Architecture Depends
stage=$(mktemp -d)
dpkg-deb -x "$pkg" "$stage"
env -i PATH=/usr/bin:/bin python3 -B tests/verify_package.py "$stage/usr"
```

在没有开发 SDK 的干净镜像中用包管理器安装同一 DEB，按 `Depends` 安装运行库。再以普通用户执行 `python3 -B tests/verify_package.py /usr`，验证实际加载的核心、插件与 CLI。TGZ 解压后传入含 `bin` 和 `lib` 的目录。另用 `tests/downstream_consumer` 做外部工程的编译链接验证。开发头文件及构建工具由编译环境提供。

在有 Docker 的 Linux 主机可执行以下回归。预先准备对应架构的本地镜像、前一版本的包、当前构建的基准工具和只含两版运行依赖的 DEB 目录。默认镜像为 `ubuntu:22.04`，可通过 `CYBER_TEST_IMAGE` 指定。脚本使用两个断网临时容器，分别测试干净安装和旧版升级、回退、再次升级。每次安装候选包后都检查 CLI、插件和三路消息收发。旧版只检查版本和控制工具帮助，生产回退还需实测旧版业务。

```bash
bash tests/verify_deb_upgrade.sh /path/to/previous.deb "$pkg" /path/to/runtime-debs \
  "$b/bin/cyber/benchmark/cyber_mixed_isolation_bench"
```

- 核心 SONAME 为 `libcyber.so.11`，安装目录保留开发链接 `libcyber.so`。旧候选版的调度、定时器和通知器对象布局已变化。所有直接使用这些 C++ 类型的应用和组件都要重编，避免混合加载两个核心。
- 本版传输插件 ABI 为 6，加载器接受 3 至 6。能力按插件版本协商。ABI 5 插件可能还需要独立的旧版 `libzenohc.so`。反向只替换新版插件会在缺失新版核心或 ABI 不匹配时失败。升级和回退均成组替换核心、插件、应用及相关配置。
- 原生 Zenoh 优先链接 SDK 的静态库，动态库配置随插件安装运行库。工具包需要 Python 3。默认关闭 Python 绑定，因此不安装依赖绑定的 `cyber_channel`、`cyber_node` 和 `cyber_service`。可使用 `cyber_v11_ctl`、`cyber_monitor`、`cyber_recorder`。该配置没有验证旧版 Python 绑定和 ROS Bridge。

## SHM 通知协议

通知环是同一主机的共享资源，和插件 ABI 分别管理。对每个共享内存命名空间、每个实际运行用户执行 `cyber_v11_ctl --json shm check`。该命令只读，不初始化运行时，不创建、不修改、不删除共享对象。

| 场景 | 选择 |
| --- | --- |
| #59 和 RC2 | 默认 v4，有 64 个通道唤醒分片 |
| #58 与 RC2 过渡 | 在每个 RC2 进程启动前设置 `CYBER_FUTEX_NOTIFIER_VERSION=3`，使用旧全局唤醒布局和默认 v3 名称。旧端自身的环满跳读行为仍存在 |
| v3 和 v4 共用同一控制依赖 | 两个通知域无法互通。禁止仅改名称来强行拼接 |
| 自定义通知域 | 所有参与者显式选用相同的版本及 `CYBER_FUTEX_NOTIFIER_SHM`。自定义域只检查选中的名称。#58 的默认借用通道固定使用 v3 名称 |

预检退出 0 表示所选对象尚未建立或其头部和大小符合预期。退出 1 表示尺寸、版本、可读性不符或发现另一默认协议对象。退出 2 表示版本配置、保留名称或参数有误。旧对象可能仅是残留，预检无法证明另一端在线。核对进程归属、配置及共享内存命名空间，禁止直接删除运行中的通知区。需要完全隔离时使用独立命名空间。

1. 保存原包、配置和运行环境。按控制依赖分组，暂停业务输入并排空旧组。
2. 成组安装目标版本，加载同一前缀的 `setup.bash`，检查协议、动态库及插件。过渡阶段先保持 v3，移除所有旧端后再按组切换 v4。
3. 用独立测试通道完成往返，确认序号、消息年龄和控制期限。只在验证后恢复业务输入。
4. 失败时保持业务暂停，停止新组并恢复旧包和配置，包括旧插件所需运行库及通知协议。复核双向通信后再恢复输入。每台主机均需验证实际回退路径。

## 运行时约定

- 环容量为 4,096。仅当未读数严格大于容量时才从仍保留的最早位置继续按通道过滤。`notification_overflow_events()` 记录因覆盖而追赶游标的次数。`overwritten_notification_slots()` 记录追赶时跳过的全局位置数，可能包括其他通道。一次追赶可以跨过多个位置。精确业务丢失以通道序号计算。
- `incomplete_notification_slots()` 记录到期限仍未提交而跳过的位置。`stale_notification_drops()` 记录对应数据块已复用的情况。`notification_timeouts()` 只对用尽正超时预算的接收操作计一次，排除非阻塞轮询及关闭唤醒。一次超时也可能跳过一个未提交位置，各项不可相加作为丢帧数。通知计数在本地通知器实例内累计，重新创建通知器后从零开始。
- `Take(0)` 最多检查一圈，遇到未提交位置保留游标。使用正超时才会在期限到达时对未提交位置执行恢复。重试过期块共享同一个单调时钟期限。`InitPrefaulted` 在启动时建立映射和游标，页面仍可能被换出。
- Classic 和 Choreography 优先调度高优先级 READY 任务。同优先级在协程让出后轮转。空闲时以最近的睡眠期限为唤醒目标。协程是协作式调度，长回调不主动让出仍可阻塞其他任务。
- `RtTimer` 和 `RtTimerGroup` 在运行时重复 `Start()` 保持幂等，停止或回收旧线程期间拒绝重启。回调内调用 `Stop()` 只请求停止，外部调用等待已认领的回调退出。不要在回调内销毁自己所属的定时器对象。
- 同组定时器串行执行。一次 epoll 返回的就绪批次内，短周期优先，相同周期保留 epoll 顺序。已开始的回调无法抢占，慢回调需要移到独立组或线程。抛异常的独立定时器退出本次运行，组内异常只暂停相应定时器，下一次外部停止、启动后可恢复周期任务。已经执行的单次任务不会重放。

## 双进程基准和判定

`Writer::PrepareLoan(max_bytes)` 在初始化后按业务最大帧借用并触碰一个原生零拷贝样本，归还时不发布。它不保证所有池槽常驻或对端就绪。业务必须在自己的测试通道验证往返，探测帧不能用于真实执行器。基准使用本机 `CLOCK_MONOTONIC`，只适用于同机双进程。

```bash
export CYBER_PATH="$PWD/cyber"
python3 -B cyber/benchmark/ci_gate.py \
  --bin "$b/bin/cyber/benchmark/cyber_v11_bench" --count 200 --bytes 65536
python3 -B tests/mixed_benchmark.py \
  --exe "$b/bin/cyber/benchmark/cyber_mixed_isolation_bench" \
  --iox "$b/plugins/transport_iceoryx2/libcyber_transport_iceoryx2.so" \
  --zenoh "$b/plugins/transport_zenoh/libcyber_transport_zenoh.so" \
  --mode mixed --sub-mode reader --seconds 10
```

- 简单 SHM 门禁先确认 20 帧预热，再按计划帧计算接收率。默认要求 100% 送达、P99 ≤ 500 μs、RSS ≤ 64 MiB。显式放宽 `--min-delivery-ratio` 仍无法放过写入失败、错序、重复和无效数据。分位数由实际样本按最近秩计算。
- 双进程模式支持 `--sub-mode zc` 与 `reader`。订阅端输出 `SUB_READY` 后发布端启动。每路全尺寸探测帧使用序号 0。所有探测帧的运行标识匹配并收到反向确认后，才从序号 1 开始计量。发布端分别报告后端初始化、准备、握手及总就绪耗时。不要并行跑共享同一组基准通道的用例。
- 发布端的每路计划数等于尝试数加跳过数，尝试数等于发送成功、借用失败和写入失败之和。默认 `--overrun skip` 会跳过已经过期的节拍并判失败，`--overrun catch-up` 供诊断旧版追赶行为。启动失败时没有正式计量窗口。
- `ctrl_p99_us` 从计划节拍计算到回调入口，包含调度推迟及借用。`ctrl_transport_p99_us` 从借用结束计算。两个口径分别报告。缺失和超期按计划数统计，分位数只用有效接收样本，空集返回 `null`。最长连续违约按序号计算。
- 默认任何控制帧延迟超过 1 ms 都失败，`--max-ctrl-late N` 可明确允许 N 帧。所有通道的缺失、重复、错序、无效帧和发送失败均导致失败。CI 的 `--smoke` 只验证计数、握手与故障退出，共享运行器上的成功不能证明控制时限。硬件验收需单列目标机、内核、实际调度策略、CPU 和 IRQ 布局、持续负载及最坏时延。

## 控制 Reader 的独占投递与校验

此轮的 `DeliveryOptions` 和 `DeliveryStats` 增加了字段，使用这些类型的 `ReaderConfig` 等 C++ 对象布局随之变化。**使用同一批头文件重编核心、插件、组件与应用，再成组切换或回滚**。传输插件基类的虚表仍为 ABI 6，`libcyber.so.11` 的 SONAME 不变。两者都不能证明旧应用可安全混用新的 C++ 对象。清理旧构建缓存，核对运行时加载路径。

普通回调 Reader 默认保持原有的共享投递。只有通过支持订阅投递的插件或 `local` 路由时，才能显式选择下面的独占线程。原生未路由的 SHM 和 IntraReader 会拒绝不支持的显式策略。组件 DAG 的调度线程与直接 Reader 回调不同，需要分别测试。

```cpp
using namespace apollo::cyber;
ReaderConfig cfg;
cfg.channel_name = "/ctrl/bench_cmd";
cfg.delivery = transport::DeliveryOptions::ReaderDefaults();
cfg.delivery.mode = transport::DeliveryMode::kDedicated;
cfg.delivery.worker_thread.cpu = 6;
cfg.delivery.worker_thread.fifo_priority = 22;
cfg.delivery.stats = std::make_shared<transport::DeliveryStats>();
// node->CreateReader<MessageT>(cfg, callback) 创建失败时停止启动流程。
```

- 每个独占订阅有一个串行回调线程，继续使用容量、字节上限、过期检查与丢弃计数。自动队龄策略与 `kAuto` 对齐，在非 TRANSIENT_LOCAL 且非 KEEP_ALL 的普通 Reader 上默认 100 ms。控制环的 1 ms 期限需要单独检查。显式 `kIsolated` 继续使用原队龄配置。
- 回调内调用 `Stop()` 可以自停，队列中的剩余工作会被取消。外部显式停止会等待在途回调和独占线程退出。资源销毁之前先停止 Reader，再卸载插件。
- 接收线程与回调线程可分别配置。原生 iox2 在初始化参数中按规范化后的通道名精确匹配，如 `wait_ms=1;spin_us=50;rx_thread=ctrl/bench_cmd,5,21`。可为不同通道重复添加规则。同一通道的订阅共享接收线程。已启动的接收线程不支持在线修改规则。
- 应用直接加载插件时，包含 `cyber/transport/backend/rx_thread.h`，调用 `transport::InitTransportBackend(backend, config)`，订阅创建后再调用 `transport::RxThreadApplied(backend, "/ctrl/bench_cmd", {5, 21})`。没有可验证能力的旧插件会被拒绝。直接调用旧插件的裸 `Init` 无法识别未知设置。通过环境配置时检查 `LoadFromEnv()` 的结果。
- CPU 的 `-1` 和 FIFO 的 `0` 各表示继承。Linux 显式请求时会读回实际设置，启动失败应停止验收。FIFO 需要可用的实时调度权限和配额，业务回调必须有界。示例中的核号和优先级仅供本轮对照。测试不会更改 IRQ、系统策略或内核。
- 异步 `Reader<RawMessage>` 从借用样本直接复制到最终消息的字符串。消息可跨回调保存，只有最后一个持有者释放才会复用缓冲区。每个订阅的闲置缓冲缓存上限为 4 MiB，历史队列与外部持有的消息不计入该上限。计数器 `raw_handoffs`、`raw_handoff_bytes`、`raw_buffer_reuses` 包含正式窗口之前的探测帧。`raw_payload_allocations` 在字符串解析后地址变化时加一，包含入队后被淘汰的帧。它不统计消息对象和共享所有权控制块的分配，因此不能与交付时的复用计数直接相加。该路径仍有一次载荷复制，带有额外 DataVisitor 的链路可能另有解析开销。

### 双进程严格测试

同一发行目录使用相同 SDK。以下示例依赖前文设置的 `b` 和 `CYBER_PATH`。先不加线程参数测默认值，然后逐项增加独占、绑核、FIFO，最后再尝试发布线程末段忙等。每次使用独立目录。

```bash
out=$(mktemp -d)
args=(--exe "$b/bin/cyber/benchmark/cyber_mixed_isolation_bench"
      --iox "$b"/plugins/transport_i*/libcyber_transport_i*.so
      --zenoh "$b/plugins/transport_zenoh/libcyber_transport_zenoh.so"
      --mode mixed --sub-mode reader --seconds 60 --overrun skip --max-ctrl-late 0)
policy=(--ctrl-delivery dedicated
        --ctrl-pub-cpu 4 --ctrl-rx-cpu 5 --ctrl-worker-cpu 6
        --ctrl-pub-fifo 20 --ctrl-rx-fifo 21 --ctrl-worker-fifo 22)
rc=0
python3 -B tests/mixed_benchmark.py "${args[@]}" "${policy[@]}" \
  --trace-prefix "$out/ctrl" >"$out/run.jsonl" || rc=$?
audit=0
python3 -B tests/reader_timing.py "$out/run.jsonl" "$out/ctrl" \
  --max-windows 5 >"$out/audit.json" || audit=$?
printf 'runner=%s audit=%s directory=%s\n' "$rc" "$audit" "$out"
test "$rc" = 0 && test "$audit" = 0
```

正式对照关闭 `--trace-prefix`，保留 runner 的退出码与两行 JSON。诊断轮写两个 CSV，在离线工具中按运行号、序号、实际 CPU、计划时刻和阶段时间重新核算。即使超时，两个进程的报告和诊断也要留存。首次越过期限的阶段只表示该处累计时间已超限，定位时还需检查前序分段。写入和接收可重叠，不能把写入耗时再次加进总时延。显式 `--ctrl-spin-us` 仅影响发布侧最后 0–300 µs 的等待，默认 0，记录的 wake 包括这段等待。后端 `--spin-us` 是独立参数。

1 kHz 控制流使用 1 KiB，感知流为 4 MiB × 30 Hz，Zenoh 为 64 KiB × 20 Hz。默认 `--perc-workload marker` 使用全尺寸样本，发布时写帧头和尾部标记。首个正式节拍也计入统计。每拍以计划时间至 Reader 回调入口为准，严格超过 1,000,000 ns 记迟到。总违约数等于接收缺失加迟到，不能再叠加发布跳拍。业务控制计算和执行器响应需另测。

### 同拍定时器和感知负载

下例在测量进程内保留 4、5、6 号 CPU 给控制线程。该策略要求实际可用的 CPU 集合包含这些核。它只约束本组进程，不隔离系统中断和其他程序。以同一组参数分别执行关闭追踪、仅开启追踪、同时开启追踪和定时器三组，检查观测带来的开销。并发性能测试请互斥使用目标板。

```bash
out=$(mktemp -d)
rc=0
taskset -c 0-3,7 python3 -B tests/mixed_benchmark.py "${args[@]}" "${policy[@]}" \
  --perc-workload image --perc-bytes 4194304 --perc-phase-us 7000 \
  --trace-prefix "$out/ctrl" --timer-cpu 7 >"$out/run.jsonl" || rc=$?
audit=0
python3 -B tests/reader_timing.py "$out/run.jsonl" "$out/ctrl" \
  --max-windows 5 >"$out/audit.json" || audit=$?
printf 'runner=%s audit=%s directory=%s\n' "$rc" "$audit" "$out"
test "$rc" = 0 && test "$audit" = 0
```

- `--timer-cpu` 只在 Reader 追踪轮启用。独立线程以控制流相同的首拍和周期绝对睡眠，保留普通调度策略，写出 `.timer.csv`。审计中的 `timer_reference.overlap` 统计定时器延误超过 1 ms 且控制违约的同拍次数。重叠只表示相关，定时器的结果不改变控制判据。
- 追踪版本 2 保留每一个计划周期的槽位。发送侧增加请求睡眠目标和发布线程 ID，接收侧增加入口和回调线程 ID。退出后写盘。内存和 CSV 大小随测试时长线性增长，长测宜关闭追踪。离线审计仍可读取版本 1。
- 感知相位默认 0，可在 0–33,332 µs 设置，控制与云端流仍同拍。帧大小支持 4,096–4,194,304 字节。使用 `image` 时会逐帧写满灰度图样，Reader 校验整个有效载荷并求亮度和。报告 `perc_fill`、`perc_processing`、`perc_finish` 分别描述填充、回调处理、从计划时刻至处理完成的耗时，`perc_finish_late` 单独统计处理结束超过一个 30 Hz 周期的帧。该合成负载不代表真实相机和 SLAM 算法的最坏耗时。
