# 动态 POD 通道与 Zenoh 单向外发桥

本页描述 opt-in 的“动态 POD”链路：由 `.proto` 生成零拷贝 POD 视图，在本机 iceoryx2 通道上传输，并可用独立 `cyber_bridge` 把指定通道单向外发为 Zenoh 上的普通序列化 protobuf。禁用时不影响既有 `*.proto` 与消息流程。

## 1. 原生依赖与构建开关

- 依赖 Protobuf（`find_package(Protobuf REQUIRED)`，含 `libprotoc`）与 C++20。生成器 `protoc-gen-cyber` 由 `tools/protoc-gen-cyber.cc` 在**主机**构建。
- `CYBER_ENABLE_ZENOH=ON` 与 `CYBER_ENABLE_ICEORYX2=ON` 构建两个原生插件 `.so`，`CYBER_BUILD_TOOLS=ON` 构建 `cyber_bridge`，`CYBER_BUILD_EXAMPLES=ON` 或 `CYBER_BUILD_TESTS=ON` 触发样例 schema 生成。原生 IPC 集成测试还需要 `zenohc` 与 `iceoryx2-cxx`。
- 只设置上述开关而未安装原生 SDK 时，得到的是能力受限的 SHM/local shim：不能跨进程，也不能充当本页的外发桥；本地动态通道与 bridge 需要真正的 `zenohc`、`iceoryx2-cxx`。
- 交叉编译时主机 `protoc` 和主机 `protoc-gen-cyber` 两者都要备好。用 `CYBER_PROTOC_EXECUTABLE` 指向可在构建机运行的 `protoc`，用 `CYBER_PROTOC_GEN_CYBER_EXECUTABLE` 指向主机版插件。两者都不能指向目标机产物。
- 原生构建示例。

```shell
cmake --preset default
cmake --build --preset default -j$(nproc)

cmake -G Ninja -S . -B build/edge-plugins \
  -DCMAKE_BUILD_TYPE=Release \
  -DCYBER_ENABLE_DDS=OFF \
  -DCYBER_ENABLE_ZENOH=ON \
  -DCYBER_ENABLE_ICEORYX2=ON \
  -DCYBER_BUILD_TESTS=ON \
  -DCMAKE_PREFIX_PATH="/path/to/zenohc;/path/to/iceoryx2-install"
cmake --build build/edge-plugins -j$(nproc)
```

生成目标 `cyber_dynamic_scan` 由 `examples/dynamic/scan.proto` 产出，`cyber_bridge` 默认即为该类型编译。

## 2. schema 示例与生成物

`examples/dynamic/scan.proto`：

```proto
syntax = "proto3";
package dynexample;
message Point { float x = 1; float y = 2; float z = 3; }
message Scan {
  uint64 seq = 1;
  uint64 send_ns = 2;
  repeated float ranges = 3;
  repeated Point points = 4;
  string frame_id = 5;
  bytes data = 6;
}
```

生成 C++ 类型 `<package>::pod::<Message>`，此处为 `dynexample::pod::Scan`（`kTypeName` 为 proto 全名 `dynexample.Scan`）。头文件位于输出目录下并保留相对路径：`examples/dynamic/scan.pb.h`、`scan.pb.cc`、`examples/dynamic/scan.cyber.h`。生成类型提供 `Proto`、`Sizes`、`SizesOf()`、`ByteSize()`、`Init()`、`Open()`、`FromProto()`、`ToProto()`、`View/MutableView`、`kTypeHash`。

## 3. schema 支持与限制

- 仅 proto3。拒绝 proto2（required 或显式默认值）、`optional`、`oneof`、`map`、`group`、repeated string/bytes、递归消息。字段名须全小写，且非 C++ 关键字或保留名。
- 消息字段必须是固定布局消息，自身不能含变长字段。标量支持全部数值类型、bool、enum、string、bytes 与 repeated 标量、enum、固定布局消息。
- 帧上限 `kMaxFrameBytes = 32 MiB`。`ByteSize()` 对溢出或超限返回 0，`Open()` 校验 magic、version、type hash 与长度。
- channel 必须规范，以 `/` 开头，无尾部 `/`，无 `//`，无空白或控制字符，无 `* ? $ #` 通配符。writer、reader、bridge 共用此校验。
- 本地通道只接受**原生 iceoryx2** 且声明零拷贝 loan 的后端。Zenoh 与 SHM、local shim 均被拒。默认专用后端就是注册表里注册名 `iceoryx2` 且声明零拷贝 loan 的那个原生后端，不走通用路由默认的 SHM 或 DDS 后端。

## 4. 下游工程 CMake

安装目录提供 `CyberDynamic.cmake`、`CyberBridge.cmake` 与 `cyber_bridge` 的 `main.cc`。安装后的 `main.cc` 与这两个 CMake 模块同目录，即 `lib/cmake/CyberRT/`，`cyber_add_dynamic_bridge` 就从该目录取用。下游示例：

```cmake
find_package(CyberRT REQUIRED)
include("${CyberRT_DIR}/CyberDynamic.cmake")
include("${CyberRT_DIR}/CyberBridge.cmake")

cyber_generate_dynamic(
  TARGET my_dynamic PROTO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}"
  PROTO "${CMAKE_CURRENT_SOURCE_DIR}/schemas/scan.proto"
  OUTPUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated")

cyber_add_dynamic_bridge(
  TARGET my_bridge
  HEADER schemas/scan.cyber.h
  TYPE dynexample::pod::Scan
  SCHEMA_TARGET my_dynamic)
```

`cyber_generate_dynamic` 生成 `.pb.cc`、`.pb.h`、`.cyber.h` 并加入 TARGET，目标不存在时建静态库。它 PUBLIC 增加输出与导入目录，链接 protobuf，启用 C++20，也可用 `OUT_VAR` 只取文件列表。插件解析顺序为 `PLUGIN` → `protoc-gen-cyber` 目标 → `CYBER_PROTOC_GEN_CYBER_EXECUTABLE` → 安装目录或 PATH。若 schema 有 `import`，所有导入的 `.proto` 都要列入 `PROTO`（外部依赖可提供已生成的 `.cyber.h` 到 include 路径）；插件会对缺失 companion header 报 `#error`，CMake 用 `DEPFILE` 跟踪导入，依赖头变化会触发重编。

`cyber_add_dynamic_bridge` 把同目录 `main.cc` 编入可执行文件，目标已存在则追加，以 `CYBER_BRIDGE_HEADER`、`CYBER_BRIDGE_TYPE` 编译期绑定类型，链接 `SCHEMA_TARGET` 与 CyberRT 核心目标（如 `cyber::core`）。

## 5. 独立 cyber_bridge（默认 dynexample::pod::Scan）

随构建生成并安装到 `bin/`，编译期固定为 `dynexample::pod::Scan`。如需别的类型，按第 4 节自建目标。

```
cyber_bridge --iox <iceoryx2-plugin.so> --zenoh <zenoh-plugin.so> \
             [--config <zenoh-config>] [--lazy-local] --channel /exact [--channel /exact2 ...]
```

- `--iox` 与 `--zenoh` 必填，插件注册名须分别为 `iceoryx2` 与 `zenoh`。加载插件即完成注册，随后 `Init`。前者须支持零拷贝 loan，后者须实现原生匹配接口，否则退出。
- `--channel` 至少一个，可重复，精确白名单，禁止通配符与重复，还需通过发布和订阅授权。
- 仅单向外发。本地零拷贝 POD 经 `ToProto` 与 `SerializeToString` 变成 Zenoh 上的普通序列化 protobuf，无反向 ingress。
- 库接口 `Start` 的第四个参数可选，类型为 `LocalSubscription`，省略时沿用 `kOnDemand`。独立 CLI 默认传 `kPrewarm`，`--lazy-local` 切回 `kOnDemand`。`--lazy-local` 不接受值，重复出现按解析错误处理。
- 预热模式在启动时为每个白名单通道建立一个本地读端，占用一个本地读端槽位。即使没有远端，回调仍会进入并做有效性检查，匹配前不做 POD 到 PB 的转换。iceoryx2 的元数据文件同步因此放在启动时完成，避免远端加入后首次创建本地读端时触发同步，也让本地通道配置问题在启动阶段暴露。
- 按需模式只在 Zenoh 端报告匹配订阅者时订阅本地，远端离开后释放本地 reader，订阅失败约 500 ms 后重试。匹配状态每 5 ms 轮询一次，发送线程在真正发布前会再次检查匹配状态。
- 每通道一个实例，运行中再次 `Start()` 被拒。队列上限 64 条或 64 MiB，满时丢最旧，单帧超过 64 MiB 直接丢弃。`cancelled` 单独统计因取消匹配或停止而失效的队列项，包括出队后被判定失效的项，与队列满或超限造成的 `dropped` 分开计数。
- `sent` 只统计后端成功接收的写入，不代表远端订阅者已确认。远端运行中退订时可能仍有在途尾部帧到达。
- `SIGINT` 与 `SIGTERM` 停止并打印每通道 `converted`、`sent`、`errors`、`dropped`、`cancelled` 及总计。解析错误返回 2，错误计数非零或清理失败返回 1。

本机回环联调用 `dynamic_bench` 的 `writer`/`bridge`/`remote` 三个角色分别在三个终端运行。stdin 每行是 `<id> <cmd>`（下例 id 用 `1`，返回 `DYN_REPLY`）；`remote` 在 `DYN_READY remote` 后必须输入 `1 join` 才会真正订阅，随后用 `1 status` 看统计、`1 quit` 退出。数据校验要求配对 benchmark writer 发送确定性序列（`--bytes 256 --hz 100`，remote 同用 `--bytes 256`）；第 6 节 `RunDynamicDemo` 只发一条手写数据，不能混用。Zenoh 对端须编译同一个 `scan.proto`，也就是 `dynexample::Scan` 的 PB，才能解析载荷。Zenoh key 表达式会去掉 channel 的前导 `/`，所以 `/dyn/scan` 在 Zenoh 上是 `dyn/scan`，发布端与订阅端用同名 channel 即可对齐。

```shell
# 终端 1：benchmark writer（确定性数据）
build/edge-plugins/dynamic_bench --role writer \
  --iox build/edge-plugins/plugins/transport_iceoryx2/libcyber_transport_iceoryx2.so \
  --channel /dyn/scan --bytes 256 --hz 100
# DYN_READY 后：1 status / 1 quit

# 终端 2：benchmark bridge
build/edge-plugins/dynamic_bench --role bridge \
  --iox build/edge-plugins/plugins/transport_iceoryx2/libcyber_transport_iceoryx2.so \
  --zenoh build/edge-plugins/plugins/transport_zenoh/libcyber_transport_zenoh.so \
  --listen tcp/127.0.0.1:7447 --channel /dyn/scan
# DYN_READY 后：1 status / 1 quit

# 终端 3：benchmark remote
build/edge-plugins/dynamic_bench --role remote \
  --zenoh build/edge-plugins/plugins/transport_zenoh/libcyber_transport_zenoh.so \
  --connect tcp/127.0.0.1:7447 --channel /dyn/scan --bytes 256
# DYN_READY 后先输入 1 join 才会订阅；然后 1 status / 1 quit
```

## 6. 本地 writer / reader 与 PB 互操作

文档化的 `Node` 接口只选用原生 iceoryx2 零拷贝后端。`node->CreateDynamicWriter<D>()` 与 `node->CreateDynamicReader<D>()` 在注册表里按名字取 `iceoryx2`，并要求它声明零拷贝 loan。Zenoh 及其 SHM loan 和 local shim 都不会被自动选中。要用其他后端，就自行加载并 `Init`，再把它显式传给 `DynamicWriter<D>(backend, channel)` 或 `DynamicReader<D>::Start(backend, channel, cb)`。

调用前先 `apollo::cyber::Init("dyn_demo");`。下面的函数可直接编译。先用非空的 proto 预分配各变长段，再取 `Sizes` 并 loan。reader 在 writer 发布前创建，writer 与 reader 的 `shared_ptr` 一直持有到写入完成。

```cpp
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "cyber/cyber.h"
#include "cyber/transport/backend/transport_backend.h"
#include "examples/dynamic/scan.cyber.h"

using Scan = dynexample::pod::Scan;

bool RunDynamicDemo(const std::string& iox_so) {
  auto* registry = apollo::cyber::transport::TransportRegistry::Instance();
  if (registry == nullptr) return false;
  std::string loaded;
  if (!registry->LoadPlugin(iox_so, &loaded, /*allow_existing=*/true)) return false;
  auto local = registry->GetBackend("iceoryx2");
  if (!local || !local->Init("wait_ms=1")) return false;

  Scan::Proto proto;
  proto.set_seq(1);
  proto.set_send_ns(2);
  proto.add_ranges(1.0f);
  auto* point = proto.add_points();
  point->set_x(1);
  point->set_y(2);
  point->set_z(3);
  proto.set_frame_id("id");
  proto.set_data("\xde\xad", 2);
  const Scan::Sizes sizes = Scan::SizesOf(proto);
  const size_t bytes = Scan::ByteSize(sizes);
  if (bytes == 0) return false;

  std::vector<std::max_align_t> buf(
      (bytes + sizeof(std::max_align_t) - 1) / sizeof(std::max_align_t) + 1);
  if (!Scan::FromProto(proto, buf.data(), bytes)) return false;
  auto opened = Scan::Open(buf.data(), bytes);
  if (!opened) return false;
  Scan::Proto roundtrip;
  if (!Scan::ToProto(*opened, &roundtrip)) return false;

  auto node = apollo::cyber::CreateNode("dyn_demo");
  if (!node) return false;

  auto reader = node->CreateDynamicReader<Scan>(
      "/dyn/scan", [](const Scan::View& v,
                  const apollo::cyber::transport::MessageInfo&) {
        Scan::Proto out;
        if (Scan::ToProto(v, &out)) (void)out.seq();
      });
  if (!reader) return false;

  auto writer = node->CreateDynamicWriter<Scan>("/dyn/scan");
  if (!writer) return false;

  auto loan = writer->Loan(sizes);
  if (!loan) return false;
  loan.view()->seq = proto.seq();
  loan.view()->send_ns = proto.send_ns();
  loan.view().ranges()[0] = 1.0f;
  return writer->WriteLoaned(std::move(loan));
}
```

生存期与并发说明如下。`LoanHandle` 不可拷贝、可移动，`view()` 只在 loan 有效且发布或析构前可用，moved-from loan 不可用。标量字段走 `view()->field`，变长段走 `view().ranges()` 一类访问器。reader 回调的 `const View&` 只在回调期间有效，不可外存，回调异常被吞掉。`Stop()` 幂等，可在回调内调用。原生 iceoryx2 后端遇到自停止时把当前订阅工作线程移入 retired 列表，随后由其他线程回收，从而避免自联结死锁。析构即退订。writer 与 reader 不可拷贝、可移动，bridge 不可拷贝或移动，析构自动 `Stop()`。

## 7. 测试与 bench

- `ctest -R dynamic` 覆盖 `dynamic_pod_test`（编解码往返、字段校验、越界或损坏输入）、`dynamic_channel_test`（loan 与 reader 语义，伪后端）、`dynamic_ipc`（需 zenohc 与 iceoryx2-cxx，驱动 `dynamic_bench` 的多进程集成）。
- 原生 IPC 测试默认使用预热模式。测试逐轮核对订阅期间的序号连续性，单独统计退订边界上已发布但未收到的尾帧。所有远端离开并通过静默检查后，测试停止本地写入，等待读端收到最后一帧，再核对本地收发总数。
- `dynamic_bench --role writer|reader|bridge|remote --channel /x [--iox so] [--zenoh so] [--listen ep] [--connect ep] [--bytes N] [--hz N]`。`writer` 与 `reader` 用 `--iox`，`bridge` 用 `--listen`、`remote` 用 `--connect` 指定 Zenoh 端点，两者另需 `--zenoh`。启动打印 `DYN_READY`，随后从 stdin 收 `<id> <cmd>`；`remote` 必须 `join` 后才订阅，`status` 输出统计，`quit` 退出。
- `tests/dynamic_ipc.py` 用独立进程跑无需求、加入、离开、重新加入的完整场景。`ctest -R dynamic_ipc` 走其中 `--quick` 短流程。加 `--cold` 则只跑冷启动烟测，让新的 remote 进程在 IPC 启动后连接、退出、确认桥转为 inactive，再重新连接。

```shell
python3 tests/dynamic_ipc.py \
  --exe build/edge-plugins/dynamic_bench \
  --iox build/edge-plugins/plugins/transport_iceoryx2/libcyber_transport_iceoryx2.so \
  --zenoh build/edge-plugins/plugins/transport_zenoh/libcyber_transport_zenoh.so \
  --cold
```

以上测试验证正确性与语义。时延读数按以下口径解释，不作性能承诺：本机 reader 的 `send_ns` 在填充完 loan、调用 `WriteLoaned` 前写入，统计到回调入口，因此不含字段填充、bridge 转换与远端 PB 解析；writer/reader 与 bridge/remote 同机时用 `CLOCK_MONOTONIC`，时间戳可比。remote 的 `p50_us/p99_us` 汇总两次 join（join/rejoin）的全部有效样本，`steady_*` 只统计每个 session 首帧回调后 500 ms 发出的帧（`send_ns >= first_callback_ns + 500ms`），用于避开 join 瞬态；`first_frame_delay_us` 是 join 到首帧回调。
