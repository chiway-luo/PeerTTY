# PeerTTY 0.7.5 换网验证

2026 年 12 月 15 日，**0.7.5 真机跨 Wi-Fi 复测失败，切回原网络后恢复**。旧探测端口过早关闭的问题已修复。在新网络稳定的 60 秒内，Windows 上的测试程序仍未收到任何带 PeerTTY 换网标记的包。

## Mac 与 Windows 真机结果

20:44 至 20:46（UTC+8），两端使用 0.7.5 传输代码临时建立独立 UDP 测试通道，每秒互发一个字节。测试程序禁用 TCP 和 UPnP，未开 SSH 服务。两端已安装的 0.7.3 和原授权保持不变。Mac 保留 Wi-Fi 与 VPN，不改防火墙。

初始路径使用 IPv6。Windows 第 30 秒在新网络上有 IPv4 地址，没有公网 IPv6 地址，直到第 97 秒才再次发生地址变化。下表使用两端各自第 30 至第 90 秒的计数增量。两端时钟起点不同，收发计数不作逐包匹配。

| 观察点 | 60 秒内的结果 |
| --- | --- |
| Windows 查询映射 | 同一端口向两个 STUN 服务核对 8 次，均得到一致的映射。换网程序还在原端口完成了 3 次重新核对。 |
| Windows 发往 Mac | 发出 240 次带映射的探测。Mac 收到 232 次认证有效、来源显示为 STUN 服务的探测，其中 90 次带映射。期间没有新地址被更新频率限制挡住。 |
| Mac 发往 Windows | 向收到的映射发出 21 次独立回程验证，Wi-Fi 13 次、VPN 8 次。其中 5 次使用备用端口。本地写入没有报错。 |
| Windows 收到的换网包 | 解密和授权校验前，带 PeerTTY 换网标记的收包数增量为 0。两端应用收包计数都停在 24。 |
| 切回原网络后 | Windows 第 105 秒恢复公网 IPv6。第 112 秒，双方都确认了 IPv6 往返，Mac 与 Windows 应用收包计数分别增至 112 和 113。 |

这次失败发生在 Windows 端校验之前。现有计数无法区分上游 NAT、VPN、网络策略和本机收包路径的影响。STUN 能返回映射，也不能证明另一台设备能通过该映射回包。不能据此认定是 Windows 防火墙导致。

原授权下的 SSH 命令在长时间中断后退出。网络恢复后，已用同一授权取回计数，并在 20:46:46 确认 Windows 临时目录已清理。独立 UDP 通道恢复不表示原 SSH 进程一直存活。需要重新打开终端时，在 Mac 运行 `peertty link`。

本地证据在 `dist/ci/0.7.5-return-window/verify/`。其中 `probe-win.log` 和 `probe-mac.log` 保存两端计数，`windows-live.log` 记录程序核对和清理结果。运行 `python3 -B dist/ci/0.7.5-return-window/verify/summary.py` 可从本地记录重新计算 `summary.json`。

## 为什么要保留上一端口

[0.7.4 真机记录](verification-2026-12-15-handover.md)中，Windows 大约每 10 秒更换一次探测端口，Mac 接收新地址也有 10 秒的间隔限制。Mac 有 15 次尚不能采用刚收到的地址。双方的计数不能确定每个包的去向，无法断定整次换网失败都由这个时序引起。

[本地测试](../internal/transport/roaming_return_test.go)让移动端在第 8 秒发送带映射的探测，第 10 秒更换端口，对端的验证请求在第 10.2 秒到达。修复前，旧端口已关闭。修复后，过期应答仍会被拒绝，但对端可以通过刚刚公布的端口完成一轮新验证。

- [端口轮换](../internal/transport/roaming_return.go)先向同一个 STUN 服务重新查询一次。收到匹配新请求的应答后，才继续使用该映射。没有应答时，在下一次检查更换端口。
- [端口回收](../internal/transport/roaming_recovery.go)以最后一次成功发出映射的时间为准，最多为一个旧端口留出 10 秒应答时间。下一轮检查会回收未选中的过期端口。已选中的端口由当前连接管理。
- 只有通过当前授权的双向验证才能切换路径。端口轮换不会延长授权，也不会让过期验证重新生效。

## 验证结果

| 场景 | 观察 |
| --- | --- |
| 模拟 IPv6 切到仅有 IPv4 的 Wi-Fi，回程可达 | 内置 SSH 原命令约 15 秒后收到预期输入并返回结果。双方确认使用 IPv4，新开的 SSH 终端也能执行命令。 |
| 模拟新 Wi-Fi 只允许一个方向收发 | 双方保持重连状态。原路径用过 IPv6 时，状态中会给出切回原网络的提示。恢复原网络后，原数据通道双向收发成功。 |
| 模拟先断开再连接原 Wi-Fi，随后跨网 | 分别在两端移动，覆盖正常路径和已经恢复过的路径，4 组通过。 |
| Mac 双窗口 | 内置客户端与系统 OpenSSH 均通过邀请页更新、登录和撤销测试。内置客户端还通过终端中断后的焦点字符、文件传输中断和临时文件清理测试。 |
| 构建与检查 | 项目短测试、传输与授权及菜单模块的竞态检查通过。Mac、Windows x64、Linux x64 静态检查通过。7 个安装包已解包，内部程序与对应单文件版一致。未在 Windows 或 Linux 上安装。 |

可在项目根目录运行以下测试。第一条命令使用进程内的虚拟网络，不会更改本机网卡。

```sh
go test -mod=readonly -race -count=1 -v -run 'TestGrantHandover|TestReturn|TestPreviousReturn|TestFailedReturn|TestIPv6Advice' ./internal/transport
python3 -B scripts/test-builtin-ssh.py dist/portable/0.7.5/peertty-macos-universal
```

本地对照记录位于 `dist/ci/0.7.5-return-window/`。其中 `late-before.log` 和 `late-after.log` 记录修复前后的结果，`dual-ssh.log` 和 `oneway-v6.log` 分别记录可达和单向场景。测试用的 Go 覆盖文件在 `dist/ci/0.7.4-handover/overlays/`，不随程序分发。

## 使用建议

当前可继续使用已经验证过的原网络。需要换网时，优先选择有可用 IPv6 直连路径的网络。若新网络只提供 IPv4，且到 Windows 的回程始终不可达，重复安装或延长等待均无法保证恢复。参见[换网后继续使用终端](usage.md#换网后继续使用终端)。
