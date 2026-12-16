# 双 VPN 下的 STUN 和 SSH 复测

2026-12-14，使用本地预览版 `0.6.5+multinic.preview.3`。**Mac 作被控端、Lima 虚拟机作控制端时，默认配置仍未打通 SSH。** 两端 VPN 保持开启，局域网隔离生效。虚拟机确实从两张网卡发包，但两路在宿主机上都走了 `utun7`。另在有可达 UDP 出口的隔离双机实验网中，新版两次都通过了 SSH 数据校验。

## 虚拟机的包从哪里出去

独立探针分别绑定源地址和网卡，向同一组 Cloudflare、Google 公网 STUN 服务发包。先核对响应来源和事务，再读取映射。以下数据不依赖 PeerTTY 选路。

| 探针位置 | Cloudflare | Google | Mac 上观察到的出口 |
| --- | --- | --- | --- |
| Mac Wi-Fi `en0` | 首次成功 | 首次成功 | `en0` |
| Mac VPN `utun7` | 0/3 | 0/3 | `utun7` |
| 虚拟机 `eth0` | 0/3 | 0/3 | `utun7` |
| 虚拟机 WireGuard `wgpt0` | 0/3 | 0/3 | `utun7` |

本机使用 [Lima user-v2](https://lima-vm.io/docs/config/network/user-v2/)，[UDP 转发器会在宿主机打开套接字](https://github.com/containers/gvisor-tap-vsock/blob/v0.8.9/pkg/services/forwarder/udp.go#L39-L41)。按虚拟机网卡分时复测，用服务的公网地址和端口匹配 Lima 进程。按网卡和服务分别统计源端口，12 次请求在宿主机上全部对应 `utun7`，`en0` 为 0。虚拟机两张网卡和 Mac 默认出口访问同一 HTTPS 服务时，服务端看到的 IPv4 也相同。

Mac 经默认出口或指定 `utun7` 向这两台服务发送连接式 UDP 请求，4 次均在 15–28 毫秒后读到 `ECONNREFUSED`。这能确认当前路径对这组请求返回拒绝，无法确定具体是哪一跳拒绝，也无法推断所有 UDP 都被拦截。

Mac 的 `en0` 自动拿到 2 个 IPv4 和 4 个 IPv6 映射候选。两次用同一源端口访问两台服务时，出口 IP 相同，映射端口不同。复查同一服务时端口稳定。双方都没有公网 IPv4 监听地址，虚拟机没有 IPv6 默认路由，对 Mac 两个可用公网 IPv6 地址逐一查路由都返回不可达。两端都没发现 UPnP 网关。

## 修复和原网络验证

| 问题 | 修复后的结果 |
| --- | --- |
| Linux 普通账号检查 `/proc/1/ns/net` 遇到 `EACCES`，旧版跳过分网卡 DNS | [核对本机解析服务所在的网络命名空间](../internal/transport/stun_scope_linux.go)，通过 [systemd-resolved 的本地接口](https://github.com/systemd/systemd/blob/main/src/shared/varlink-io.systemd.Resolve.c) 分网卡查询。相同账号自检时查询从 0 次变为 4 次，`eth0`、`wgpt0` 各成功绑定 5 个 UDP 套接字。 |
| 内置 STUN 域名只得到 `198.18.0.0/15` 内的合成 IPv4 | [默认多网卡策略](usage.md#两端都在私网时)保留原地址，并限于内置服务向对应供应商做 HTTPS 补查。真实配对时每张网卡向每个服务的公网地址各发出 11 个 STUN 请求，映射仍为 0。虚拟机 `doctor -require-mapping` 正确返回 1。 |
| 单次命令行连接在生成回执前就耗尽探测次数 | [修改单次连接的重试上限](../internal/transport/peer.go)，仍受授权期限、撤销和建链超时约束。修改前两路批准前各发 66 个公网探测包，批准后均为 0。最终构建批准后各发 600 个，回包均为 0。菜单的长期授权原先就有单独的等待机制。 |
| Mac 为新连接反复探测仍保留在系统中的旧 IPv6 | [新连接按网卡和网段筛选地址](../internal/transport/candidate_filter_darwin.go)。同一网卡同一 /64 有可用的新地址时跳过弃用地址。本机 IPv6 接口候选从 9 个降到 3 个，系统地址与现有连接不变。 |

**单次 SSH。** 两端用新身份和默认 `auto`，没有填写公网 IP、STUN 地址或指定网卡。Mac 的临时 OpenSSH 只监听回环端口，本机登录和数据校验先通过。虚拟机生成回执用时 10.28 秒。批准后 60.02 秒超时。宿主机与签名公网候选匹配的 4 个 UDP 套接字均走 `utun7`，采样累计发送 152,320 字节，收到 0 字节。Mac 未收到本次远端 SSH 登录。

**菜单授权。** 通过管道驱动两端文本菜单，独立读取 `peertty status`。Mac 核验回执并批准后显示“建立直连”，控制端提示“等待直连 · 已批准则无需重复操作”。60.29 秒时被控端提示继续等待。到 66.60 秒，两张网卡的公网探测计数都从 164 增至 174，回包仍为 0。两端均为 0 个终端，未显示已选用的网卡。已撤销这两份临时授权。

## 有可达线路的隔离对照

两台 Linux 虚拟机分别位于独立私网和 NAT 后，使用实验室的 `extreme nat` 链路。两端各有可通信的 WireGuard 默认路由。仅对实验进程模拟分网卡 DNS，默认查询返回合成地址，`eth0` 的查询指向实验网 STUN 服务。PeerTTY 仍使用 `auto`。管理通道仅传递配对和测试材料。

| Linux 构建 | 收到回执后延迟批准 | 两端选中路径 | 批准至命令完成 | SSH 校验 |
| --- | --- | --- | --- | --- |
| preview.2 | 12 秒 | 无映射，未建链 | 超时 | 未登录 |
| preview.3 | 12 秒 | `udp srflx/srflx · eth0` | 25.51 秒 | 通过 |
| preview.3 | 20 秒 | `udp srflx/srflx · eth0` | 29.58 秒 | 通过 |

两次成功均通过原生 OpenSSH 核对主机名、账号和 4096 字节随机数据的 SHA-256，双方正常退出。该对照验证了可达线路上的自动选路，尚未覆盖两家独立运营商之间的公网连接。

## 验证范围

- macOS 上 `go test -count=1 ./cmd/... ./internal/...` 与加 `-race` 的 10 个产品包全部通过。macOS、Linux ARM64 的产品包 `go vet` 通过。Linux ARM64 上分别在当前网络和隔离网络运行 15 项专项测试，均通过且无跳过。
- 根目录 `go test -count=1 ./...` 另有 3 个 `research/wifi-cellular-sandboxes` 实验包缺少独立编译所需符号，分别为 `fixture`、`heartbeat-direct-20261206/experiment` 和 `revision-20261204/experiment`。这些实验文件未改动。
- macOS、Linux、Windows 的 amd64 与 arm64 单文件构建通过校验。仅实测了 macOS ARM64 和 Linux ARM64。未发布或替换系统安装的 0.6.5。
- 已清理测试密钥、临时 SSH、临时计数表和对照网络。原有 Mac VPN、虚拟机测试账号的 WireGuard 及局域网隔离均保留。

[脱敏记录、源码修改前后的计数和构建摘要](../lab/results/dual-vpn-2026-12-14.json) · [上次现场记录](verification-2026-12-07.md)
