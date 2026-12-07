# Rust 吞吐基准

## 当前结论（2026-12-07）

Rust **明文代理路径已观测到超过 10 Gbit/s**：512 MiB 和 4096 MiB 两轮各 9 次
正式传输都超过 10 Gbit/s。不过两轮代理的精确数值均未满足稳定性门槛，不能
把中位数或峰值宣传成稳定保证。4096 MiB 这一轮的代理中位数为 12.096 Gbit/s。

Rust **TUN 尚未测到 10 Gbit/s**：4096 MiB 这一轮稳定中位数为 1.673 Gbit/s。
加密出站路径尚未测量。测试源码为修复后的
`23b249830ed485c79f51902c88836abcb4708f94`；这些结果不代表已发布 Android
`.so` 或 Windows 包的实机吞吐。两轮完整数据和环境条件见本文末尾。

## 测量范围

`rust-benchmark` 在 GitHub Actions 的 `ubuntu-24.04` runner 上测单连接下载。
客户端、Rust 内核、本地 HTTP CONNECT 节点和 HTTP 源站都在同一台机器。
节点只允许连接本次测试的源站，不访问外网，也不解析公网域名。

| 路径 | 数据经过的位置 |
| --- | --- |
| baseline | curl → 本地源站；用于观察收发工具本身的吞吐 |
| proxy | curl → Rust mixed inbound → 规则 → HTTP CONNECT 出站 → 本地节点 → 源站 |
| tun | curl → Linux TUN → Rust TCP 状态机 → 规则 → 相同出站、节点和源站 |

这是**明文 HTTP CONNECT 的本机端到端吞吐**。它包含客户端、节点、操作系统和
调度开销，不是独立测出的内核 CPU 上限，也不代表公网、加密节点、Android 手机
或 Windows Wintun 的速度。不能用它直接证明加密节点达到 10 Gbit/s。
与 Go 基准使用相同的本机下载思路和明文出站类型，但工具实现、硬件和运行时间
仍会影响结果；跨 runner 的绝对数字不能用来断言 Rust/Go 的性能比例。

## 可复现的方法

实现位于：

- `.github/workflows/rust-benchmark.yaml`：CI 构建、测试、测量和产物留存。
- `scripts/rust_bench.py`：TUN 创建、DNS 查询、curl 测量与路径验证。
- `examples/benchmark_peer.rs`：本地源站和 HTTP CONNECT 节点；复用内存中的
  256 KiB 随机数据块，不读磁盘，也不启用压缩。
- `src/main.rs` 的 `--bench-tun-fd`：把 CI 创建的 fd 交给现有生产 TUN runtime，
  不另写一套用于跑分的 TCP 实现。

默认每次下载 512 MiB，预热 1 次后，记录 9 次完整传输。每次新建一个 curl
连接，不做多连接并发。耗时取 curl 的 `time_total`，包含建连和请求过程。
TUN 的 MTU 固定为 1500，不开启 GSO 或其他仅供基准使用的优化。

每次下载都必须满足 HTTP 200、接收字节数与设定长度完全相等。proxy 和 tun
还要求本地节点恰好增加一次连接，且内核下载计数至少增加完整文件大小。
显式清除环境代理，并设置 curl 的代理绕过规则，避免 `NO_PROXY` 静默绕过内核。
TUN 地址通过真实 TUN DNS 查询取得，不能直接使用未分配的 fake IP。

输出保留全部样本、中位数、样本标准差、CV 和极差：

- `Gbit/s = MiB/s × 1,048,576 × 8 ÷ 1,000,000,000`。
- `CV = 样本标准差 ÷ 均值 × 100%`。
- `spread = (最大值 ÷ 最小值 − 1) × 100%`。
- 至少 3 个样本、CV ≤ 5%、spread ≤ 10% 时才标记 `stable: yes`。
  CI 测量成功与结果稳定是两回事；不把不稳定样本中的峰值作为性能结论。

所有编译和测试都在 Actions 执行。在包含基准实现的 Rust 分支派发：

```bash
gh workflow run rust-benchmark.yaml \
  --repo threely-lab/skyward-core --ref fix/windows-rust-desktop \
  -f size=512 -f runs=9 -f warmup=1
```

Go 默认分支上的 workflow 注册文件用于 GitHub 的 dispatch 发现机制；实际执行
内容和内核源码由 `--ref` 指定，不能直接在 Go 分支构建 Rust 内核。

运行摘要显示三条路径的中位数、Gbit/s、CV、spread 和稳定性。
`rust-benchmark` artifact 保存 JSON、全部样本日志、内核/节点日志及环境记录，
环境记录包含源码 SHA、CPU 型号、系统、工具链和二进制 SHA256。在线产物保留
30 天；引用性能数据时，应同时留下运行链接、精确 SHA、测试参数和设备信息。

## 实测记录

2026-12-07 的初始运行 `47771843411` 无效：TUN 使用了未经 DNS 分配的地址，
并且缺少本地节点转发；代理路径也未排除环境代理绕过，未校验完整下载和内核
计数。该运行输出不能用于 Rust 吞吐声明。

修正版的小文件检查 `47774227046` 已验证 DNS 和代理路径，但 TUN 在接收
262,022 字节正文后停住。排查发现生产下载桥接队列上限为 256 KiB，而读取端
以 `len > 256 KiB` 判断满队列；条件永远不成立，后续读取会被有界队列丢弃。
补充超过队列容量的大文件回归测试，并让读取长度受剩余空间限制，空间释放时
立即通知读取端。此项是数据完整性修复，不能据此宣称达到 10 Gbit/s。

回归测试 `slow_tun_receiver_keeps_download_beyond_queue_capacity` 在修复前的
[运行 47776403526](https://github.com/threely-lab/skyward-core/actions/runs/47776403526)
失败：应收 1,048,699 字节，实际停在 262,144 字节；其余 354 项单元测试通过。

[修复后运行 47776701887](https://github.com/threely-lab/skyward-core/actions/runs/47776701887)
在 `d47a46953ee257e28d732b107ff775d1d4834c4d` 上通过：355 项单元测试、8 项
集成测试和三条真实下载路径均成功。该轮为 16 MiB × 3 次的路径检查，全部
结果都未满足稳定性条件；代理路径约 10.005 Gbit/s 的中位数不作为 10G 证据。

### 512 MiB 正式测量

[运行 47777275043](https://github.com/threely-lab/skyward-core/actions/runs/47777275043)
成功，源码为 `23b249830ed485c79f51902c88836abcb4708f94`，CPU 为 Intel Xeon
6975P-C，runner 可用 4 个逻辑 CPU。工具链为 Rust 1.100.1、curl 8.5.0。
每次 512 MiB，丢弃预热 1 次，测量 9 次。355 项单元测试和 8 项集成测试通过。

| 路径 | 中位数 MiB/s | Gbit/s | CV | spread | 稳定 |
| --- | ---: | ---: | ---: | ---: | --- |
| baseline | 7251.6 | 60.831 | 13.0% | 61.6% | 否 |
| proxy | 2138.9 | 17.942 | 8.1% | 25.2% | 否 |
| tun | 227.9 | 1.911 | 3.1% | 11.8% | 否 |

三条路径均完成全量下载和路径校验，但都未达到预设稳定性门槛。该轮已经
观测到代理路径超过 10 Gbit/s；不能将 17.942 当成稳定性能指标，TUN 也没有
达到 10 Gbit/s。所有正式样本与环境摘要长期保留在
[原始数据](benchmark-results/2026-12-07-47777275043.json)，不剔除异常样本。

为降低短传输的调度噪声，追加 4096 MiB × 9 次测量，预热仍为 1 次；结果单独
记录，不替换或隐藏本轮结果。

### 4096 MiB 复测

[运行 47777752776](https://github.com/threely-lab/skyward-core/actions/runs/47777752776)
成功，源码与上一轮相同，内核和辅助程序的 SHA256 也分别一致。CPU 为 AMD
EPYC 9V45，runner 可用 4 个逻辑 CPU，Rust 1.100.1、curl 8.5.0。每次 4096
MiB，丢弃预热 1 次，测量 9 次。355 项单元测试和 8 项集成测试通过。

| 路径 | 中位数 MiB/s | Gbit/s | CV | spread | 稳定 |
| --- | ---: | ---: | ---: | ---: | --- |
| baseline | 5979.9 | 50.163 | 0.8% | 2.1% | 是 |
| proxy | 1441.9 | 12.096 | 7.4% | 20.2% | 否 |
| tun | 199.5 | 1.673 | 2.2% | 6.4% | 是 |

三条路径均完成全量下载和路径校验。9 次代理测量都超过 10 Gbit/s，但精确
吞吐仍有波动，不将 12.096 Gbit/s 宣称为稳定性能保证。TUN 达到本轮稳定性
门槛，吞吐约为 1.67 Gbit/s，尚无 TUN 达到 10 Gbit/s 的证据。两轮 CPU 不同，
不能将数值下降归因于文件大小，也不能将其判为代码性能回退。

[原始数据](benchmark-results/2026-12-07-47777752776.json) 保留全部 9 个正式
样本、环境摘要和二进制哈希；完整过程日志仍可从本轮 Actions artifact 下载。

测量过程中修复的下载队列问题已包含在本分支中。没有修改加密协议、TCP 窗口
或 TUN 批量 I/O 来提高跑分；后续若以 TUN 万兆为目标，应单独分析和优化生产
数据路径，并继续用同一套完整下载与路径校验验证。
