# 有线双机时钟探针

在受信任的 64 位小端 Linux 网络上，以 20 Hz 独立测量 [CyberRT 跨机时钟](../../docs/time_sync.md)。主机必须是参考时钟，读取其系统时间。从机使用 `TimeSync::TrySyncedNow`，并与校时进程共享 `CYBER_TIMESYNC_DIR`。测试不调整时钟。探针端口与 NTP 端口分开，示例中的 41486 只用于本次测试。

从仓库根目录编译探针并在从机运行。交叉编译可将 `g++` 换为目标工具链的编译器。

```bash
g++ -std=c++20 -O2 -I. tests/time_sync_probe/peer.cc \
    cyber/time/time.cc cyber/time/duration.cc cyber/time/time_sync.cc -o clock_peer
timeout 120 ./clock_peer 192.168.11.1 192.168.11.116 41486
```

主机运行 Python 3 脚本。按从机实际配置选择 `--mode virtual` 或 `--mode system`。不要覆盖已有 CSV。去掉 `--peer` 即可重算既有数据。

```bash
python3 tests/time_sync_probe/probe.py run.csv --mode virtual \
    --bind 192.168.11.116 --peer 192.168.11.1 --port 41486 --count 1800
python3 tests/time_sync_probe/probe.py run.csv --mode virtual --count 1800
```

每次交换保留一行原始数据，时间单位 ns。缺包、序号不连续、失锁、缺少时间戳或无效 RTT 会使测试以非零状态退出。输出同时显示期望、实收、锁定和可计算的数量。百分位按绝对值升序取下标 `floor(q × n)`，最大下标 `n−1`，与旧探针一致。

- `application` 使用应用层四时间戳和紧邻的同步时间与原始时间之差，对照原测量方式。理论上估计值等于实际钟差加上两个方向时延差的一半。
- `kernel_rx_host_tx` 使用主机内核发包 `k1`、从机内核收包 `k2`、从机应用回复前 `t3` 和主机内核收包 `k4`。主机必须支持 Linux UDP 软件发送和接收时间戳。从机发包仍含驱动排队。计算 `((k2 - k1) + (t3 - k4)) / 2`，虚拟模式另加当前 `delta`，系统模式不再重复补偿。
- `clock_estimate` 在每一有效帧上，从最近 1 秒内按内核 RTT 取最快 3 个原始钟差的中位数，少于 3 个时使用现有帧，最后应用当前虚拟补偿量。失锁、跳变、断序或停顿时重建窗口。每帧都有估计，前后估计之间存在相关性。窗口抑制短时排队，也可能延迟识别短时变化，不能替代逐包结果。
- `host_rx_wait` 和 `peer_rx_wait` 分别给出两端从内核收包到应用返回的时间。`chrony_uncertainty` 是从机读取的本机时间质量估计。主机 API 可用性需单独查看主机校时服务状态。

内核时间戳仍包含 USB、虚拟化、物理链路和双向不对称产生的误差。没有共同 PPS 或硬件时间基准时，以上结果不能证明真实绝对钟差的上界。参考 [RFC 5905 §8](https://www.rfc-editor.org/rfc/rfc5905.html#section-8) 和 [Linux 时间戳接口](https://docs.kernel.org/networking/timestamping.html)。
