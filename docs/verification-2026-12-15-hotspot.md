# PeerTTY 0.7.7 测试记录

**本地模拟通过，安装版的真机跨网恢复仍待验证。** 本次在 Mac 上模拟 Windows 先失去热点、随后接入仅有 IPv4 的 Wi-Fi。短时断网检查原终端能否继续收发且进程号不变。长时断网检查旧终端关闭后，能否沿用原授权新开终端并执行命令。

## 真机记录

2026 年 12 月 15 日，Mac 和 Windows 运行 0.7.6，位于不同局域网。时间均为 UTC+8。

| 时间 | 观测 |
| --- | --- |
| 21:42:18 | 重新配对后，双方通过 IPv6 建连。 |
| 21:42:31 至 21:45:35 | Windows 接入第二个 Wi-Fi。Mac 收到了新的 IPv4 映射并尝试回包。Windows 当时报告已发出映射，未收到对端探测。切回原网络后恢复。 |
| 21:47:46 至 21:51:26 | Windows 断开热点，随后重新接入原网络。原授权仍可执行命令。 |

两段时间没有重叠。无线网络的接入记录只能说明设备连上了接入点，不能证明当时互联网一直可用。[上一轮独立 UDP 通道成功的记录](verification-2026-12-15-ipv4.md)不能替代安装版的终端验收。

21:58 至 22:00 又对照了已安装的 0.7.6 和一条独立 UDP 通道。独立通道包含端口排序和提前保留探测信息的改动，当时还没有加入断网期间首次查询超时后换端口的改动。22:00:17 左右，Mac 上的两个计数都停止增长。0.7.6 的原终端累计收到 137 次回复，独立通道累计收到 115 条消息。

现场确认 Windows 已关机。没有取得 Windows 端最后的计数，无法确认本轮是否完成切网。这轮不计入跨网成功率。未在真机上安装 0.7.7，临时测试文件的清理尚未确认。

## 本地验证

模拟使用进程内虚拟网络。Mac 侧同时有 Wi-Fi 和 VPN，部分数据包的来源被改写。每次只有经过双向验证的路径才能承载数据。下表的超时标准均为接入新网络后 18 秒，保持原有测试时限。

| 场景 | 修改前 | 修改后 |
| --- | --- | --- |
| 10 个 IPv4 目标，初始网络分别使用 IPv4 和 IPv6，每种网络各有 4 组端口组合 | 0.7.6 有 5 组超时。全部 8 组在第二个网络单独建连时都能收发 | 8 组原通道均恢复。测试时两个查询端口每批合计最多探测 8 个已公布的目标 |
| 离线 8 秒后再接入新网络，仅指定的普通映射或备用端口可用 | 只调整探测顺序和时机时，4 组中有 2 组超时 | 首次映射查询超时后换端口重试，4 组均恢复 |

第一组对照在测试时只给 Wi-Fi 分配两个备用端口，并补入无法回包的 VPN 候选。为检验这个条件是否影响结果，又只改动虚拟网络，让 VPN 只能联系一台 STUN 服务，Wi-Fi 可以联系两台。此次运行使用原样的产品传输代码，10 个目标的 8 组组合全部通过。

另用内置 SSH 验证 4 组场景。每组先离线 8 秒，再从原网络切到第二个网络、切回、再次切到第二个网络。原命令每次都返回相同进程号，同一授权下还能新开终端。最长连续显示断线约 11.9 秒，从检测到断线开始计时。后台关闭卡住终端的等待时间仍为 15 秒。

又将这 4 组场景的离线时间延长到 220 秒。测试程序在双方检测到断线 15 秒后，模拟后台关闭旧 SSH 会话，保留原授权。接入第二个网络后，4 组均通过 IPv4 双向验证，原控制通道能继续收发。自新网络可用起，沿用原授权新开内置 SSH 并完成命令收发用时 9.9 至 11.9 秒。这里模拟的是两端程序始终运行、网络中断，未测试电脑关机或重启后恢复授权。

本机 Mac 安装包中的程序通过了授权、终端输入、窗口大小调整、文件传输、撤销、焦点事件和多窗口状态刷新测试。逐一核对了 7 个安装包的版本、架构和程序文件。Windows 和 Linux 安装包未在对应系统上安装。Windows 程序未签名，macOS 安装包未签名、未公证。

## 复测

在仓库根目录运行以下命令。单向通信的用例要求原路径失效后保持断开，直至原网络恢复。

```sh
go test -mod=readonly -race -count=1 -v -run 'TestGrantHandover|TestReturn|TestPairedTargets|TestQuietPair' ./internal/transport
go test -mod=readonly -count=1 . ./cmd/... ./internal/...
go test -mod=readonly -race -count=1 . ./cmd/... ./internal/...
```

本机对照测试和日志位于 `dist/ci/0.7.7-return/`，不随安装包分发。端口组合见 `grid0.log`、`grid3.log` 和 `fixture.log`，先断网再切换见 `gap0.log`、`gap1.log`，内置 SSH 短时和长时断网分别见 `gap-ssh.log`、`long-ssh.log`。安装包测试见 `builtin-ssh.log` 和 `installer-check.log`。在保留这些测试文件的构建机上，可以重新运行对照。

```sh
go test -mod=readonly -race -count=1 -parallel=10 -v -overlay=dist/ci/0.7.7-return/overlays/grid.json -run '^TestGrid' ./internal/transport
go test -mod=readonly -race -count=1 -parallel=10 -v -overlay=dist/ci/0.7.7-return/overlays/fixture.json -run '^TestGrid' ./internal/transport
go test -mod=readonly -race -count=1 -v -overlay=dist/ci/0.7.7-return/overlays/gap-ssh.json -run '^TestGrantHandover(ReusesMapped|FromIPv6|NeedsConsistent)' ./internal/transport
go test -mod=readonly -race -count=1 -v -overlay=dist/ci/0.7.7-return/overlays/long-ssh.json -run '^TestGrantHandover(ReusesMapped|FromIPv6|NeedsConsistent)' ./internal/transport
```

真机验收时，在已升级的两端建立一次授权。保持 Mac 的 Wi-Fi 和 VPN 不变，在同一个 Windows PowerShell 窗口中[对比切网前后的进程号](usage.md#换网后继续使用终端)。还要确认 Windows 在第二个 Wi-Fi 上时就能执行命令。若切回原网后才恢复，应单独记录。
