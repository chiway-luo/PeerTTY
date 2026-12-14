<p align="center">
  <img src="assets/peertty-icon.png" width="80" height="80" alt="">
</p>
<h1 align="center">PeerTTY</h1>
<p align="center"><strong>面向工程师和 Agent 的点对点 SSH 远程调试工具</strong></p>
<p align="center">
  <a href="docs/install.md">安装</a> ·
  <a href="#首次连接">首次连接</a> ·
  <a href="docs/usage.md#用-agent-远程调试">Agent 远程调试</a> ·
  <a href="docs/usage.md">使用手册</a> ·
  <a href="docs/usage.md#两端都在私网时">连接排查</a> ·
  <a href="CHANGELOG.md">版本记录</a>
</p>
<p align="center">
  <a href="docs/testing.md"><img src="assets/coverage.svg" alt="macOS 上测得的 Go 单元测试语句覆盖率"></a>
</p>

PeerTTY 通过原生 OpenSSH 连接开发机与待调试的现场设备或测试机。设备方核对回执并批准限时授权后，两端即使分处不同私网，也可以尝试直连。连接建立后，工程师和开发机上的 Agent 可以共用这条通道。

- **交互排障。** 在开发机运行 `peertty link` 打开远端终端。需要一边看日志、一边复现问题时，可以再开一个窗口。
- **Agent 远程调试。** 让 Agent 在已配对的开发机上执行 `peertty link -- hostname` 核对目标，再运行远端测试，读取输出和退出码。[查询服务与取回日志](docs/usage.md#用-agent-远程调试)

<p align="center">
  <img src="assets/peertty-menu.png" width="780" alt="PeerTTY v0.6.6 主菜单，当前待配对，可选择控制设备或允许被控制">
</p>

## 为什么用 PeerTTY

- **终端流量直接在两端传输。** PeerTTY 优先尝试 UDP，可用 STUN 发现出口映射，也可通过支持 UPnP 的网关临时映射 UDP 端口。UDP 暂未连通时，只要一端能访问另一端凭证中的 TCP 监听地址，就能尝试通过 TCP 直连。设备无需向公网开放 SSH 的 22 端口。
- **多网卡自动选路。** 开着 VPN 时，默认并行尝试可用网卡。UDP 连接会验证备用线路，可用 `peertty status` 查看当前和备用网卡。[查看网络自检结果](docs/usage.md#两端都在私网时)
- **设备方决定谁能连、能连多久。** 两端为本次配对生成签名密钥。被控方通过独立渠道交付一次性配对码，在本机批准回执。授权到期或被撤销时，同一授权下的终端和文件传输一起断开。

> 如果 UDP 打洞失败，两个网关又都拦截入站 TCP，双方需要先取得一条可达路径，例如接入同一个可路由的专网。PeerTTY 只使用直连。[排查直连失败](docs/usage.md#两端都在私网时)

两台 Ubuntu ARM64 虚拟机上验证了双 NAT 下的 UDP 打洞、UDP 被封锁时的 TCP 登录，以及丢包、单向断网和切换网络后 SSH 会话的恢复行为。[双协议验证](docs/verification-2026-11-25.md) · [断网恢复实测](docs/verification-2026-12-02.md)

## 首次连接

两端安装 PeerTTY 0.6.6，然后在终端运行 `peertty`。Debian / Ubuntu 可使用 APT，Fedora / RHEL 提供签名 RPM，macOS 和 Windows 提供原生安装包。[下载 v0.6.6](https://github.com/chiway-luo/PeerTTY/releases/tag/v0.6.6) · [APT 安装](docs/linux.md#通过-apt-安装) · [各平台安装指南](docs/install.md#获取安装包)

1. **被控方发邀请。** 选 `2 允许被控制`，设置授权时长（支持 `1–24` 小时或如 `30m`，默认 1 小时），把邀请私发给控制方，再通过电话或另一条已确认身份的渠道单独交付配对码。
2. **控制方回执。** 在主菜单粘贴邀请，输入配对码并确认登录账号。按回执页提示把回执发回同一私聊，与被控方核对本次会话指纹。等待批准时按回车可重新复制回执，返回菜单后用 `/receipt` 找回。
3. **被控方批准。** 粘贴回执，核对控制设备名和授权范围，再输入 `y`。临时密钥只允许登录页面列出的账号。选择系统 SSH 时，批准会允许该设备连接本机 SSH，可登录账号由本机 SSH 策略决定。

授权有效时，在控制端另开窗口运行 `peertty link` 可再开终端，`peertty cp` / `peertty sftp` 可直接传输文件。输入 `exit` 关闭当前窗口。要结束整份授权，在任一端运行 `peertty revoke`。

使用 UDP 时，任一端换网后，只要一方还能联系到另一方的已知 UDP 地址并收到回包，支持换网恢复的两端就会沿用原授权。[换网后继续使用终端](docs/usage.md#换网后继续使用终端)

若配对已批准却连不上，先在两端运行 `peertty doctor` 检查每个 STUN 连通性、NAT 映射类型与路由器 UPnP 支持，再按[网络自检结果](docs/usage.md#两端都在私网时)排查。

## 深入使用

| 想做什么 | 从这里开始 |
| --- | --- |
| 更换安装方式或自行打包 | [安装与构建指南](docs/install.md) |
| 查看授权状态、重开终端、传文件或撤销 | [管理一次授权](docs/usage.md#重开终端查看状态和撤销) |
| 从 Agent 运行远端命令或在脚本中配对 | [Agent 远程调试](docs/usage.md#用-agent-远程调试) · [命令行配对](docs/usage.md#脚本用法) |
| 复测覆盖率或验证网络行为 | [单元测试与覆盖率](docs/testing.md) · [双机网络实验](lab/README.md) |

## 许可证

PeerTTY 采用 [Apache License 2.0](LICENSE)。各第三方依赖保留原有许可证，版本、版权声明和许可全文见[第三方许可声明](THIRD_PARTY_NOTICES.txt)。

从本版源码构建后，运行 `peertty --licenses` 即可离线查看两份文件。
