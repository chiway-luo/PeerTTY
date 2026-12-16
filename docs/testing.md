# 运行测试

在项目根目录使用 Go 1.26 或更新版本运行单元测试，生成语句覆盖率报告。

```sh
go test -short -count=1 -coverpkg=peertty/... -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
```

末行 `total: (statements)` 是单元测试执行的语句占当前平台全部 Go 包语句的比例。用 `go tool cover -html=coverage.out` 可以逐文件查看哪些语句已执行。

目标是 **macOS 单元测试语句覆盖率超过 95%**。比较前后使用相同的 `-short`、`-coverpkg` 和平台，不为达标剔除生产文件或把全量集成测试计入单测成绩。Linux 和 Windows 有不同的平台代码，分别报告，不互相替代。

覆盖提升优先验证有行为价值的分支：授权后台进程的启动、失败与收尾；OpenSSH 检查与回收；交互界面的取消、异常输入和重试。单测使用本地替身，不改系统 SSH、防火墙或剪贴板；需要真实系统服务或双机网络的场景保留在全量测试或实验验证中。

GitHub Actions 在 Linux amd64、Linux arm64、macOS 和 Windows 上分别运行 `go vet`、全量测试、全量竞态检查、构建和单元测试覆盖率统计。每个系统上传独立的 `unit-coverage-<runner>` 工件，包含原始覆盖率和逐函数报告。macOS 工件还包含逐分支报告。

README 徽章采用 macOS 的单元测试结果。推送到 `main` 后，四组原生检查和两组 Linux 桌面检查全部通过才会更新徽章。本机可用 macOS 报告生成同一徽章。

```sh
python3 scripts/coverage_badge.py coverage.out
```

运行 `go test ./...` 同时验证原生 SSH 子进程、后台授权和两端连接。用 `go vet ./...` 做静态检查，`go test -race ./...` 检查竞态。[五机覆盖率与 CI 实测](verification-2026-11-26.md) · [测试工作流](../.github/workflows/test.yml) · [双机网络实验](../lab/README.md) · [多终端授权验证](verification-2026-11-21.md) · [早期版本验证](verification-2026-11-20.md)

## 多轮换网测试

在仓库根目录运行。需要 Go 1.26 或更新版本和支持 `-race` 的编译环境。测试使用内存中的独立网络，不切换本机 Wi-Fi。每次断网和超时都按实际时间等待，默认的单元测试跳过这组用例。[0.7.8 对照记录](verification-2026-12-16-network.md) · [0.7.10 直连测试](verification-2026-12-16-direct.md)

### 一次跑完

用 Python 3.9 或更新版本运行[换网测试脚本](../scripts/test-roaming.py)。默认跑 3 轮，每轮 299 个换网场景。下面的命令用 `--cross` 追加 48 个组合场景，用 `--ipv6` 追加 24 个切到新 IPv6 网络的场景，再用 `--ssh` 运行 34 个内置 SSH 场景，三轮共 1,215 次。SSH 测试使用本机当前账号，适用于 macOS 和 Linux。只测传输时去掉两条命令中的 `--ssh`。

```sh
python3 scripts/test-roaming.py dist/ci/roaming-run --cross --ipv6 --ssh
python3 scripts/test-roaming.py dist/ci/roaming-run --cross --ipv6 --ssh --summarize
```

第一次运行时给出一个新目录。脚本逐组保留 Go 的原始 JSON 日志，遇到用例失败会继续下一组。出现失败、跳过、缺轮或缺少重新配对对照时，最终退出码为非零。第二条命令只汇总已有记录。要调整轮数，给两条命令加相同的 `--rounds` 参数。

`Streams verified on B` 表示原数据通道、控制通道和新通道都在 B 完成了收发。超过时间目标但最终恢复的用例也会计入这一列，测试仍算失败。数据超时和 SSH 超时可能发生在同一次切换中。无回程的双 NAT 负对照单列切回 A 后的结果。

### 分组复测

下面的命令可以单独运行。只看常用场景时，运行第一条即可。

```sh
PEERTTY_NETWORK_MATRIX=1 go test -mod=readonly -race -count=3 -parallel=16 \
  -timeout=45m -shuffle=121601 -v \
  -run '^TestRoaming(Networks|CandidateOrder|Combined|NoReturnPath|LossPhase|ReplyLoss|Hotspot|SplitPorts)$' \
  ./internal/transport
```

这条命令每轮运行 137 个场景。A 是原网络，B 是新网络。除只通备用端口的两项外，每项会先在独立的虚拟网络上验证 B 能否单独配对和收发数据，然后重建路由器，用 A 上的首份授权测试换网。这样 B 的单独配对不会提前打开 NAT 回程。

| 测试 | 每轮场景数 | 检查内容 |
| --- | ---: | --- |
| `TestRoamingNetworks` | 68 | IPv4、IPv6、Wi-Fi 和 VPN、NAT 类型、不同断网时长、端口组合和暂时阻断。 |
| `TestRoamingCandidateOrder` | 12 | 两个探测端口分别搭配 6 种地址顺序。 |
| `TestRoamingCombined` | 12 | 换网叠加查询超时、延迟、丢包或单向阻断。 |
| `TestRoamingLossPhase` | 11 | 每 11 个换网帧丢 1 个，遍历所有起始偏移。 |
| `TestRoamingReplyLoss` | 8 | 按方向丢弃前 1 或 2 个路径验证回复。 |
| `TestRoamingHotspot` | 16 | 10 个候选端口叠加断网、延迟、端口提示晚到或验证回复丢失。 |
| `TestRoamingSplitPorts` | 8 | 一个端口可以传递换网信息，只有另一个端口能双向收发。遍历两端端口组合和两种初始 IP 版本。 |
| `TestRoamingNoReturnPath` | 2 | 两侧 NAT 都按对端地址和端口过滤。B 上可以重新配对，原授权不能误报恢复，切回 A 后必须能重新收发。 |

要复测默认的 299 个场景，先用下面的命令代替第一条，再运行后面的 72 项补充测试和 20 项换网恢复测试。下面的命令覆盖 207 项，含前面的 137 项和 70 项丢包测试。每轮复用相同的故障参数，端口分配、线程调度和路由器抖动可能变化。

```sh
PEERTTY_NETWORK_MATRIX=1 PEERTTY_NETWORK_STRESS=1 go test -mod=readonly -race \
  -count=3 -parallel=16 -timeout=55m -shuffle=121619 -v \
  -run '^TestRoaming(Networks|CandidateOrder|Combined|NoReturnPath|LossPhase|ReplyLoss|Hotspot|SplitPorts|Burst|LossSweep|FirstReturnLoss)$' \
  ./internal/transport
```

| 新增测试 | 每轮场景数 | 检查内容 |
| --- | ---: | --- |
| `TestRoamingLossSweep` | 46 | 分别每 7、9、13、17 个换网帧丢 1 个，遍历各周期的起始位置。 |
| `TestRoamingFirstReturnLoss` | 16 | 在唯一可用的端口组合上，丢掉固定端发回的前 1 或 2 个换网帧，覆盖 IPv4 和 IPv6 起步。 |
| `TestRoamingBurst` | 8 | 时延抖动叠加连续丢包，每 23 个换网帧连续丢 2 个或每 31 个连续丢 3 个。 |

另有 72 项检查只看 IP 地址时容易漏掉的情况。每组各跑 3 轮。

```sh
PEERTTY_NETWORK_STRESS=1 go test -mod=readonly -race -count=3 -parallel=16 \
  -timeout=10m -shuffle=121625 -v -run '^TestRoamingOldDiscovery$' ./internal/transport
PEERTTY_NETWORK_STRESS=1 go test -mod=readonly -race -count=3 -parallel=16 \
  -timeout=10m -shuffle=121626 -v -run '^TestRoamingSharedExit$' ./internal/transport
PEERTTY_NETWORK_STRESS=1 go test -mod=readonly -race -count=3 -parallel=16 \
  -timeout=10m -shuffle=121628 -v -run '^TestRoamingSocketFault$' ./internal/transport
PEERTTY_NETWORK_STRESS=1 go test -mod=readonly -race -count=3 -parallel=16 \
  -timeout=18m -shuffle=121629 -v -run '^TestRoamingOldExitTiming$' ./internal/transport
```

| 补充测试 | 每轮场景数 | 检查内容 |
| --- | ---: | --- |
| `TestRoamingOldDiscovery` | 16 | 旧网络仍能查询公网地址，但无法联系对端。断网 8 或 15 秒，验证旧地址确实收到过查询回复。 |
| `TestRoamingSharedExit` | 8 | 变更内网地址，公网 IPv4 不变。禁用旧地址后，在新地址分别统计收发。 |
| `TestRoamingSocketFault` | 16 | 两个独立网络分配相同内网 IPv4，公网地址改变。控制端和被控端分别切换，模拟旧端口发送失败和新端口暂时无法绑定、读写失败。 |
| `TestRoamingOldExitTiming` | 32 | 旧网络能查到公网地址时，分别从 IPv4 和 IPv6 切换到 IPv4。断网时间从 6 到 27 秒，覆盖端口更新前后的 16 个时点。 |

看 `data_ms` 了解原通道在新网络可用后第一次双向收发用了多久。选用临时阻断的场景从解除阻断时开始计时。超过 18 秒就算失败，测试最多再观察 18 秒。还要检查两端的路径验证、原控制通道和新开的数据通道。两个无回程场景单独统计，不计为 B 上恢复成功。

### 换网恢复

再测 20 项，检查单向 VPN、ICE 回包丢失和端口复用。每项先在 B 上单独配对，再从 A 切到 B，验证原授权下的数据收发。

```sh
PEERTTY_NETWORK_MATRIX=1 go test -mod=readonly -race -count=3 -parallel=16 \
  -timeout=15m -shuffle=121637 -v -run '^TestRoaming(OneWayIngress|ICEHealth|PortReuse)$' ./internal/transport
```

| 场景 | 每轮场景数 | 检查内容 |
| --- | ---: | --- |
| `OneWayIngress` | 4 | VPN 保留真实来源但只能接收，回程需要另一张网卡。 |
| `ICEHealth` | 12 | 探测和数据使用不同端口，分别丢弃两端最初的 1 至 3 个 ICE 回复。单独统计被网关拦截的探测和被测试丢弃的回复。 |
| `PortReuse` | 4 | 旧网仍能查询地址，断网 17 秒或 34 秒后换网。强制重复分配已经关闭的端口，检查原连接。 |

### 组合故障

在 299 项之外，用下面的命令单独运行 `--cross` 对应的 48 项。每项都让发送地址提示的端口与实际传输数据的端口分开。从 IPv4 和 IPv6 分别切换到 IPv4，两端各有两个可选端口，每组共 8 种组合。

```sh
PEERTTY_NETWORK_CROSS=1 go test -mod=readonly -race -count=3 -parallel=12 \
  -timeout=21m -shuffle=121631 -v -run '^TestRoamingCrossFaults$' ./internal/transport
```

| 场景 | 额外条件 |
| --- | --- |
| `old07`、`old11`、`old17` | 旧出口能查询地址，无法联系对端。控制端公布 10 个目标端口，可用的 VPN 端口排在同组最后。分别断网 7、11、17 秒。 |
| `shared` | 两张网共用公网 IPv4，私网地址不同。断网 9 秒，丢弃新网络前两次地址查询的回复。 |
| `same_lease` | 控制端换网。两个独立网络分配相同的私网 IPv4，新端口前两次读取失败。 |
| `burst` | 断网 4 秒，叠加 85 毫秒延迟和 30 毫秒抖动，每 29 个换网帧连续丢 2 个。 |

### 切到新的 IPv6 网络

这组测试分别让控制端或被控端从 IPv4 和 IPv6 切到一个新 IPv6 前缀。切换时同时阻断旧 IPv6 地址和新网络的 IPv4 路径。每次先用独立网络验证在 B 上能直接配对，再检查原授权下的双向收发。

```sh
PEERTTY_NETWORK_IPV6=1 go test -mod=readonly -race -count=3 -parallel=24 \
  -timeout=12m -shuffle=121633 -v -run '^TestRoamingIPv6Destination$' ./internal/transport
```

| 场景 | 额外条件 |
| --- | --- |
| `gap8`、`gap25` | 分别离线 8 秒、25 秒再接入新网络。 |
| `upstream`、`downstream` | 离线 4 秒后接入新网络，分别阻断换网端的上行或下行 13 秒。阻断期间不能误报恢复。 |
| `jitter` | 离线 4 秒，IPv6 路径最小时延为 140 毫秒，另加最高 40 毫秒抖动。 |
| `loss` | 离线 4 秒，接入新网络后每 17 个换网帧连续丢 2 个。 |

### 原 SSH 会话

在 macOS 或 Linux 上，用下面的命令运行 34 个内置 SSH 场景，包括 8 个端口分流、10 个丢包、12 个旧网络仍能查询地址和 4 个单向 VPN 场景。每次会用临时密钥登录本机当前账号，在断网期间写入一行文本，检查换网后收到的内容、原命令进程号和新登录。测试通过内存管道连接 SSH，不启动系统 sshd。

```sh
PEERTTY_NETWORK_SSH=1 go test -mod=readonly -race -count=3 -parallel=8 \
  -timeout=12m -shuffle=121610 -v -run '^TestRoamingSplitSSH$' ./internal/transport
PEERTTY_NETWORK_SSH=1 go test -mod=readonly -race -count=3 -parallel=10 \
  -timeout=12m -shuffle=121627 -v -run '^TestRoamingLossSSH$' ./internal/transport
PEERTTY_NETWORK_SSH=1 go test -mod=readonly -race -count=3 -parallel=12 \
  -timeout=12m -shuffle=121630 -v -run '^TestRoamingOldExitSSH$' ./internal/transport
PEERTTY_NETWORK_SSH=1 go test -mod=readonly -race -count=3 -parallel=4 \
  -timeout=12m -shuffle=121638 -v -run '^TestRoamingRecoverySSH$' ./internal/transport
```

测试每 100 毫秒检查两端连接状态。任一端连续断开达到 15 秒，即使收到命令回复也记作失败。这里没有启动授权后台。要检查实际终端回收时间，用[两台 Linux 虚拟机的内置 SSH 测试](../lab/README.md#用内置-ssh-连续测试换网)。交叉编译和虚拟网络测试都不能替代真实 Windows 切网。

如果本地 `dist/ci` 保存了不同包的临时 Go 文件，`go test ./...` 会把它们一起读入。保留这些记录时，用 `go test -count=1 . ./cmd/... ./internal/...` 单独验证产品源码，增加 `-race` 检查竞态。

## Linux 桌面与菜单

每次推送、PR 和手动触发都会在 Ubuntu 24.04 的 amd64 和 arm64 上运行 `Linux desktop clipboard and terminal menus`。在装有 Go 和 Python 3 的 Ubuntu 测试机上，可以从项目根目录复现。

```sh
sudo apt-get install -y --no-install-recommends xvfb xauth xclip sway wl-clipboard openssh-client
bash scripts/test-linux-desktop.sh
```

脚本以普通用户身份启动独立的 Xvfb 和无显示器的 Sway，使用临时配置与本机测试端口。缺少桌面、粘贴客户端或指定回归用例时，检查会失败。

两个伪终端分别运行被控端和控制端。测试关闭自动复制，隐藏控制端的外部剪贴板工具，分别提交 `c` 和空回车。X11 用 `xclip` 粘贴，Wayland 用 `wl-paste` 粘贴，结果都与菜单 `v` 的回执全文逐字节比较。

剪贴板用例还检查两套桌面同时可用、Wayland 套接字缺失，以及合成器退出后遗留套接字这三种情况。每种情况都验证 PeerTTY 的 `p` 能读回刚复制的同一份回执。

菜单用例也覆盖连接设置纠错、小窗口重看回执、退出后粘贴、核对指纹、重选、批准和撤销。测试在批准前打开回执详情，批准后验证第一次回车返回回执页，第二次回车才调用测试 SSH 程序。[桌面启动脚本](../scripts/test-linux-desktop.sh) · [菜单用例](../scripts/test-desktop-menu.py)

## 单元测试分支覆盖率

在仓库根目录运行：

```sh
go run scripts/branchcov.go selftest
go run scripts/branchcov.go > branches.txt
tail -1 branches.txt
```

第二条命令在临时副本中测试，不改工作区或生产二进制。只统计当前平台的项目生产 Go 包，执行 `go test -short -count=1`，不计测试文件、第三方依赖或其他平台独有代码。报告以 `MISS` 列出未覆盖位置，`FILE` 汇总逐文件，`TOTAL` 给出覆盖数/总数；按未四舍五入的计数严格比较是否超过 90%。

报告统计条件的真和假、短路表达式实际求值的子条件、`switch` 与 `select` 进入的分支，以及 `range` 的零次和至少一次。没有默认分支的 `switch` 还统计未匹配结果。`fallthrough` 会计入实际进入的两个分支。无条件循环只统计循环体内的条件。遇到 cgo、`goto` 或带标签的 `range`，工具会报错并指出位置。

## 内置 SSH 配对测试

在 macOS 或 Linux 的普通账号下运行。脚本使用两个临时配置、两个伪终端和本机直连，关闭 STUN 和自动复制，把菜单进程的 `PATH` 指向空的测试目录。无需启停系统 SSH。

```sh
go build -o ./peertty ./cmd/peertty
python3 scripts/test-builtin-ssh.py ./peertty
python3 scripts/test-builtin-ssh.py ./peertty --expiry
```

第一条测试验证批准前拒绝登录、终端输入和尺寸变化、并发命令、文件往返、撤销和拒绝再次登录。第二条让一分钟授权自行到期。给第一条命令加上 `--host-binary ./peertty-old`，可以指定另一版本作为被控端。另可用 `--system-client` 检查外部 OpenSSH 客户端与内置被控端的互通。

Windows 在普通和管理员 PowerShell 窗口各测一次。先在仓库运行以下测试，核对内置 SSH 启动、命令权限和临时授权凭据。交叉编译不能验证 Windows 的进程权限。

```powershell
go test -count=1 ./internal/builtinssh ./internal/identitystate ./internal/console -run 'TestWindowsBuiltinHostKeepsProcessPrivileges|TestWindowsControlKeyFollowsWorkerElevation|TestAdministratorHostDisclosesPowerBeforeApproval'
```

再用两份独立配置配对。在被控端核对授权范围，确认只在管理员会话显示「管理员权限」。批准前控制端无法登录。批准后检查 PowerShell 输入、窗口缩放、命令退出码和文件往返。管理员会话还要确认同一账号的普通窗口无法批准回执，重新打开管理员窗口可以查看和撤销。撤销后再尝试登录，应被拒绝。
