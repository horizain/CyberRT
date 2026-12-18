# CyberRT 跨机校时

每台主机启动一个 `cyber_timesync`，由它只读查询系统 Chrony 或管理独立的 Chrony 进程，应用通过 `libcyber` 读取同一份校时状态。默认关闭。服务退出时只停止自己启动的进程，不改写系统配置或 RTC。

| 模式 | 操作系统时间 | `Time::SyncedNow()` |
| --- | --- | --- |
| `virtual` | Chrony 以 `-x -U` 运行，允许普通用户使用 | 在本机时间上叠加 Chrony 的当前时间修正量，并按频率估计外推到读数时刻 |
| `system`，`system_owner: external`（默认） | 只读查询现有系统 Chrony，限从机 | 锁定后直接读取系统时间 |
| `system`，`system_owner: cyber` | 由 CyberRT 启动的 Chrony 校时，需要 root | 锁定后直接读取系统时间 |

## 启动

启用 CMake 的 `CYBER_BUILD_TOOLS` 时默认构建离线 Chrony 4.9 和 linuxptp 4.4 软件包，需要 GNU Make、C 编译器和 Python 3.8+。安装后 `libexec/cyber/` 包含 `chronyd`、`chronyc`、`ptp4l` 和 `pmc`。使用 `-DCYBER_BUNDLE_CHRONY=OFF` 可改用系统安装的工具。两个软件包以独立进程运行，源码、COPYING 和构建说明分别位于 `share/cyber/chrony/` 和 `share/cyber/linuxptp/`。内置构建用于可信局域网，未启用 NTS。

先在每台机器加载安装目录的 `setup.bash`，编辑 `$CYBER_PATH/conf/time_sync.yaml`。该文件支持一个 `time_sync` 节和两空格缩进的无引号标量，地址使用 IPv4。以下示例中 WSL 提供参考时间，RK3588S 跟随。离线主时钟仅提供局域网相对时间，UTC 精度取决于主机自身。

主机示例

```yaml
time_sync:
  enabled: true
  backend: chrony
  role: master
  mode: virtual
  bind: 192.168.11.116
  allow: 192.168.11.1/32
  port: 41483
```

从机示例

```yaml
time_sync:
  enabled: true
  backend: chrony
  role: client
  profile: standard
  mode: virtual
  master: 192.168.11.116
  port: 41483
  max_uncertainty_ms: 5
  sync_timeout_ms: 10000
  step_on_start: false
```

使用独立 Chrony 进程时，两端端口必须一致，默认 UDP 123。建议为 CyberRT 主机单独分配高端口（如上例），避开已有的 NTP 服务。普通用户使用高端口，同时为服务、Monitor 和所有业务进程指定相同的、当前用户有权创建的目录。例如在各自的登录会话中执行以下命令。

```bash
export CYBER_TIMESYNC_DIR="${XDG_RUNTIME_DIR:-/tmp}/cyber-timesync-$(id -u)"
export APOLLO_ENV_WORKROOT="$HOME/.cyber"
cyber_launch start "$CYBER_PATH/conf/time_sync.launch"
```

也可以把 `time_sync.launch` 里的 binary 模块并入已有 launch，或单独运行 `cyber_timesync --config /path/to/time_sync.yaml`。每台主机只需要一个实例。默认运行目录是 `/run/cyber-timesync`，只允许目录所有者写入。公开状态文件只读，Chrony 控制套接字放在私有子目录中。服务收到 SIGINT 或 SIGTERM 会清理子进程和状态。连续启动失败最多重试三次。

### 专用有线网

从机可将 `profile` 改成 `lan`，适用于正常往返耗时低于 4 ms 的自管有线局域网。适用于 `virtual` 和 `system_owner: cyber`。外部 Chrony 的轮询参数由管理员在系统服务中配置。主机维持原配置。

- 默认 `standard` 保留 `minpoll 0 maxpoll 1`，稳定后约 1 至 2 秒一次。
- `lan` 使用 `minpoll -3 maxpoll -3 xleave filter 7 maxdelay 0.004 maxdelaydevratio 50`。链路条件允许时每秒约 8 次轮询，使用交错模式、7 次轮询的滤波和 4 ms 的往返延迟上限。相对默认值放宽基于抖动的剔除条件，让 USB 网卡的小幅时延变化更容易被接受。时间源流量会增加。
- 4 ms 限制是 **Chrony 校时样本** 的接收条件。独立探针保留原始数据。跨路由、无线、高负载或高延迟链路优先选择 `standard`，避免长期没有可用于校时的样本。不要对公共时间服务器使用高频轮询。
- `max_uncertainty_ms` 仍按原规则检查。测得的偏差 P99 与系统能承诺的误差范围是两项不同指标。用 `chronyc ntpdata` 核对实际交错模式与时间戳类型。

详见 [Chrony 服务器参数](https://chrony-project.org/doc/4.9/chrony.conf.html) 和 [跨机钟差探针](../tests/time_sync_probe/README.md)。

### 和系统校时服务共存

- **只需 CyberRT 业务时间**时，使用 `virtual`。独立进程带 `-x`，使用专属配置、PID 和控制套接字，关闭 UDP 命令端口。从机设置 `port 0`，只向主机发起请求。系统时间跳变时会丢弃虚拟时钟模型并重新锁定。
- **已有系统 Chrony** 时，从机设置 `mode: system`，省略 `system_owner` 或填 `external`。CyberRT 只对 `/run/chrony/chronyd.sock` 发起 `chronyc tracking` 查询，要求有访问权限。配置中 `master` 填预期的时间源 IPv4 地址，`port` 不会修改外部服务，也不作为来源校验条件。来源不符时不发布有效同步时间。服务缺失、不可用或退出时不会自行启动另一个校时进程。此模式拒绝 `profile: lan` 和 `step_on_start: true`。
- **专门由 CyberRT 校系统时间**时，需确保主机上没有其他会写系统时钟的服务或定时任务，再显式配置 `mode: system` 和 `system_owner: cyber`。默认渐进校准。仅在允许跳时的维护窗口内给从机设置 `step_on_start: true`。首次启动会生成 `makestep 0.1 1`，允许在第一次更新时跳时。进程内部重试不会再次开启跳时。重启整个服务会重新读取该选项。停止服务不会撤回已发生的时间变化。

`system` 启动时及跟踪期间会检查可见的校时进程，包括 chronyd、ntpd、ntpdate、run_ntpd.sh、systemd-timesyncd、phc2sys 和 ptp4l。发现冲突就退出，仅清理自己启动的子进程。不同运行目录下的托管实例在同一网络命名空间内也互斥。主机启动前检查 UDP 绑定，运行中检查 IPv4 监听端口是否被共用。轮询有检测间隔，容器隔离、隐藏进程和短时任务都可能导致漏检。生产部署仍应由主机服务管理器明确指定唯一的调钟服务。

### 系统已安装 Chrony 时如何选版本

| 使用方式 | 程序选择 | 发生异常时 |
| --- | --- | --- |
| `system_owner: external` | 只调用系统 `/usr/bin` 或 `/usr/sbin` 下的 `chronyc`，通过系统套接字查询 `tracking` | 缺少客户端、控制套接字不可用、CSV 字段不兼容或来源不符时，拒绝输出有效时间，不切换到托管模式 |
| `virtual` 或 `system_owner: cyber` | 优先使用 `libexec/cyber` 中成套的 `chronyd` 与 `chronyc`。整个工具对均不存在时才使用系统工具对 | 私有目录只装了一半、版本标识不一致或托管混合模式缺少 SOCK 和 `selectopts` 能力时拒绝启动 |

系统 Chrony 无需与内置版本一致。外部模式要求系统客户端能解析本机守护进程的 `chronyc -n -c tracking`，当前支持 14 列格式。实际轮询周期由系统决定，使用 64 秒或更长轮询时，应根据允许的守时长度显式配置 `sync_timeout_ms`，避免默认 10 秒使稳定跟踪的系统时钟频繁过期。应用仍需检查当前误差是否满足业务要求。

### 硬件 PTP 与 NTP 自动回退

下例用于**专门交由 CyberRT 管理的从机**。部署前确认这台机器没有其他调钟任务，且分配给 CyberRT 的物理网卡及 PHC 可由它独占。将接口、PTP 域和备用 NTP 地址改为实际值。不要让备用 NTP 和 Grandmaster 使用互不相干的本地时间基准。

```yaml
time_sync:
  enabled: true
  backend: ptp_chrony
  role: client
  mode: system
  system_owner: cyber
  ptp_interface: eth0
  ptp_domain: 0
  master: 192.168.11.116
  port: 41483
  profile: standard
  max_uncertainty_ms: 5
  sync_timeout_ms: 10000
  step_on_start: false
```

`master` 和 `port` 指定备用 NTP 服务器。PTP 使用单个物理接口、域号 0 至 127、UDP/IPv4、E2E 和硬件时间戳。用 `ethtool -T eth0` 确认有硬件发送、接收、原始时间戳和关联的 PHC 编号。运行时直接查询该网卡关联的设备，避免误用虚拟机时钟或其他网卡的 PHC。

| 配置 | PTP 端 | Chrony 端 |
| --- | --- | --- |
| `system_owner: cyber` | 启动私有的 `ptp4l -H -s`，仅调整网卡 PHC | 独立 Chrony 是唯一调节系统时间的进程，CyberRT 控制 PTP 选源和 NTP 回退 |
| `mode: virtual`，删除 `system_owner` | 仅读取已有单端口硬件 `ptp4l` 及 PHC | 独立 `chronyd -x` 完成相同的选源和回退，不改系统时间或 PHC |
| `system_owner: external` | 同样只读已有硬件 PTP | 仅读取系统 Chrony。实际切换策略由管理员配置在系统服务中。外部 PTP 参考源须使用 `refid PTP`。若外部服务在 PTP 失锁后仍选择旧源，CyberRT 拒绝报告锁定，不强制改源 |

读取已有 PTP 时需要访问 `/run/ptp4l` 和对应 PHC。只发 [pmc GET 请求](https://www.linuxptp.org/documentation/pmc/)，linuxptp 4.4 的只读套接字不提供 `PORT_PROPERTIES_NP`。托管模式为 `ptp4l` 单独指定两个管理套接字。所有模式均不启动 `phc2sys`。混合模式不支持多个 PTP 端口或由其他伺服程序共同调钟。

1. **启动与选择**。私有 Chrony 一直轮询 NTP。PTP 初始不可选。每轮核对接口、硬件时间戳、从端状态、主时钟身份和存在标记、PTP 时标、有效 UTC 偏移及闰秒标记。主从偏差绝对值须不超过 100 µs，最近一次 PTP 入站时间距 PHC 须小于 3 秒。PHC 读数用前后两次系统时间夹取，选 5 次中跨度最短且不超过 50 µs 的一次。根据通告的 UTC 偏移进行时标转换，通过 [Chrony SOCK 参考源](https://chrony-project.org/doc/4.9/chrony.conf.html) 提交样本。
2. **失锁与恢复**。无 PHC、管理查询失败、主时钟失联、时间戳超过 3 秒未更新、UTC 信息无效或有闰秒预告时，停止送样并禁止选择 PTP。私有实例通过 [selectopts 与 reselect](https://chrony-project.org/doc/4.9/chronyc.html) 重新选源。收到同一主时钟和 UTC 偏移下连续 3 个不同的新时间戳后，才重新允许优先选择 PTP。切换不重启 Chrony，不重复触发启动跳时。
3. **业务判定**。以实际 `tracking` 结果为准。仅当 `state=locked` 时使用时间，`source=ptp` 表示已选择硬件参考源，`source=ntp_fallback` 表示混合模式正在使用备用 NTP。若两源均不可用或超出误差预算，不保证连续有效。微秒级业务还应检查来源和误差，禁止把 NTP 降级当作 PTP 精度。混合模式使用 CTS2 状态文件，服务和读取端应一起升级。新读端仍兼容普通 Chrony 模式的 CTS1。

生产验收应在具备 PHC 的主机上先核对 PTP 锁定，保持 NTP 在线，依次测试断开 Grandmaster、恢复 Grandmaster、两个来源都不可用以及系统原有服务晚启动。自动化测试采用真实 Chrony 和模拟的硬件测量，不能给出物理链路的绝对精度或切换时延承诺。

## 业务接口

```cpp
#include "cyber/time/time_sync.h"

using namespace apollo::cyber;
Time timestamp;
TimeSyncStatus quality;
if (TimeSync::TrySyncedNow(&timestamp, &quality)) {
  // timestamp 和 quality 来自同一次读取
}
```

- `Time::SyncedNow()` 失锁返回 `Time::MIN`，`TimeSync::GetUncertaintyNs()` 失锁返回 `UINT64_MAX`。需要明确区分状态时使用 `TrySyncedNow`。
- `offset_ns` 表示 NTP 估计时间减系统时间。虚拟模式的估计误差包含根离散度、半个根延迟的绝对值和采样间隔内的频偏不确定度。系统模式额外计入未完成的校正量。此值是相对参考源的估计，无法证明非对称链路上的真实绝对误差。
- 服务约每 500 ms 原子更新一次快照。C++ 每线程最多缓存 50 ms，每次读取检查系统时间和单调时间的相对跳变。心跳超过 2 秒或检测到超过 2 ms 的跳变时拒绝返回有效时间。源样本超时进入 `holdover`，误差超限进入 `syncing`，只有 `locked` 可用。
- `Time::Now()`、`Time::MonoTime()` 和回放时钟保持原有语义。定时和本地超时使用单调时间。虚拟模式需要双方显式使用同步时间戳。现有 Writer、Reader 和消息 TTL 仍沿用原接口，不能混减系统时间与虚拟时间，也不要在系统校准后继续套用旧的固定钟差。

## 诊断和测试

`cyber_time_status` 仅在锁定时返回 0，显示本机模式、来源、偏移、频偏、估计误差和样本年龄。Monitor 顶栏显示当前主机的同步状态。Prometheus 导出带有 `mode`、`state`、`source` 标签的 `cyber_v11_time_sync_locked`，并在锁定时导出 `cyber_v11_time_sync_offset_ns` 和 `cyber_v11_time_sync_uncertainty_ns`。本地参考源的 0 表示它自身定义了时间基准。

```bash
ctest --test-dir build -R 'cyber_(time_sync|chrony|ptp|v11_metrics_exporter)_test' --output-on-failure
```

自动化主从测试只使用回环地址、高端口和虚拟模式。真实系统调钟需要独立维护窗口。
