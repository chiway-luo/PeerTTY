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

PeerTTY 通过 SSH 连接开发机和现场设备。从 0.7.0 起，Windows、macOS 和 Linux 版默认内置 SSH 客户端、服务端和 SFTP，两端各运行一个程序即可配对。设备方核对回执并批准限时授权后，两端即使分处不同私网，也可以尝试直连。连接建立后，工程师和开发机上的 Agent 可以共用这条通道。

- **交互排障。** 在开发机运行 `peertty link` 打开远端终端。需要一边看日志、一边复现问题时，可以再开一个窗口。
- **Agent 远程调试。** 让 Agent 在已配对的开发机上执行 `peertty link -- hostname` 核对目标，再运行远端测试，读取输出和退出码。[查询服务与取回日志](docs/usage.md#用-agent-远程调试)

<p align="center">
  <img src="assets/peertty-menu.png" width="780" alt="PeerTTY v0.6.6 主菜单，当前待配对，可选择控制设备或允许被控制">
</p>

## 为什么用 PeerTTY

- **终端流量直接在两端传输。** PeerTTY 优先尝试 UDP，可用 STUN 发现出口映射，也可通过支持 UPnP 的网关临时映射 UDP 端口。UDP 暂未连通时，只要一端能访问另一端凭证中的 TCP 监听地址，就能尝试通过 TCP 直连。设备无需向公网开放 SSH 的 22 端口。
- **多网卡自动选路。** 开着 VPN 时，默认并行尝试可用网卡。UDP 连接会验证备用线路，可用 `peertty status` 查看当前和备用网卡。[换网后继续使用终端](docs/usage.md#换网后继续使用终端) · [查看网络自检结果](docs/usage.md#两端都在私网时)
- **设备方决定谁能连、能连多久。** 两端为本次配对生成签名密钥。被控方核对回执上的会话指纹，在本机批准连接。授权到期或被撤销时，同一授权下的终端和文件传输一起断开。

> 如果 UDP 打洞失败，两个网关又都拦截入站 TCP，双方需要先取得一条可达路径，例如接入同一个可路由的专网。PeerTTY 只使用直连。[排查直连失败](docs/usage.md#两端都在私网时)

两台 Ubuntu ARM64 虚拟机上验证了双 NAT 下的 UDP 打洞、UDP 被封锁时的 TCP 登录，以及丢包、单向断网和切换网络后 SSH 会话的恢复行为。[多轮换网与内置 SSH 测试](docs/verification-2026-12-16-network.md) · [双协议验证](docs/verification-2026-11-25.md) · [断网恢复实测](docs/verification-2026-12-02.md)

## 首次连接

两端运行 `peertty`，无需安装 OpenSSH、开启远程登录或启动 sshd。Windows 被控端从管理员窗口启动时，批准后对方也有管理员权限。日常使用建议打开普通窗口。

建议两端都安装 [PeerTTY 0.7.11](https://github.com/chiway-luo/PeerTTY/releases/tag/v0.7.11)，用 `peertty --version` 核对版本。[各平台安装指南](docs/install.md#获取安装包) · [APT 安装](docs/linux.md#通过-apt-安装) · [从源码安装](docs/install.md#从源码安装)

1. **被控方发邀请。** 选 `2 允许被控制`，设置授权时长（支持 `1–24` 小时或如 `30m`，默认 1 小时），把邀请私发给控制方。
2. **控制方回执。** 在主菜单粘贴邀请，确认登录账号。在同一私聊里发回回执，保留回执页以便核对指纹。等待批准时按回车可重新复制回执，返回菜单后用 `/receipt` 找回。
3. **被控方批准。** 粘贴回执，通过电话等可信渠道核对双方显示的会话指纹。指纹一致、授权范围正确，再输入 `y`。内置模式允许对方以页面列出的当前用户执行命令、读写文件。

> 拿到邀请的人都能生成回执。请只批准已核对指纹的那一份。需要其他账号、系统认证策略或兼容 0.6.7 控制端时，被控方先用 `peertty menu -ssh-mode system` 发邀请。[选择 SSH 模式](docs/usage.md#选择-ssh-模式)

授权有效时，在控制端另开窗口运行 `peertty link` 可再开终端，`peertty cp` / `peertty sftp` 可直接传输文件。输入 `exit` 关闭当前窗口。要结束整份授权，在任一端运行 `peertty revoke`。

使用 UDP 直连时，任一端切换 Wi-Fi 后，PeerTTY 会在原授权内自动寻找新路径。只要能把新地址发给对方并验证双向收发，就能继续使用原授权。若网关把所有来自新地址的探测都挡住，仍可能需要重新配对。[换网后继续使用终端](docs/usage.md#换网后继续使用终端) · [换网实测](docs/verification-2026-12-16-direct.md)

若配对已批准却连不上，先在两端运行 `peertty doctor` 检查每个 STUN 连通性、NAT 映射类型与路由器 UPnP 支持，再按[网络自检结果](docs/usage.md#两端都在私网时)排查。

## 深入使用

| 想做什么 | 从这里开始 |
| --- | --- |
| 更换安装方式或自行打包 | [安装与构建指南](docs/install.md) |
| 查看授权状态、重开终端、传文件或撤销 | [管理一次授权](docs/usage.md#重开终端查看状态和撤销) |
| 从 Agent 运行远端命令或在脚本中配对 | [Agent 远程调试](docs/usage.md#用-agent-远程调试) · [命令行配对](docs/usage.md#脚本用法) |
| 复测覆盖率或验证网络行为 | [单元测试与覆盖率](docs/testing.md) · [双机网络实验](lab/README.md) |

## 隐私与签名

[隐私政策](docs/privacy.md) · [Code signing policy](docs/code-signing.md)

## 许可证

PeerTTY 采用 [Apache License 2.0](LICENSE)。各第三方依赖保留原有许可证，版本、版权声明和许可全文见[第三方许可声明](THIRD_PARTY_NOTICES.txt)。

从本版源码构建后，运行 `peertty --licenses` 即可离线查看两份文件。
