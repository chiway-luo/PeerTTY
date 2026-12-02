# 2026-11-26 单元测试覆盖率与原生 CI 验证

五个环境均使用 Go 1.27.4。每个环境依次通过 `go vet ./...`、10 个包的全量测试、10 个包的全量竞态检查、原生构建和短测试覆盖率统计。全量测试和竞态检查均使用 `-count=1`。最终源码与依赖快照的 SHA-256 为 `0c2f558713f379309d55965a91b123732810b1068e56cb596fecfc145303eae7`。

| 原生环境 | 修改前语句覆盖率 | 修改后语句覆盖率 | 最终覆盖语句 |
| --- | ---: | ---: | ---: |
| macOS arm64 | 91.6% | 92.4% | 5330 / 5771 |
| Lima engineer，Linux arm64 | 91.3% | 92.1% | 5359 / 5821 |
| Lima device，Linux arm64 | 91.3% | 92.1% | 5359 / 5821 |
| local_humble，Linux amd64 | 91.4% | 92.2% | 5368 / 5821 |
| T14p，Windows 11 amd64 | 83.1% | 85.3% | 5026 / 5894 |

语句覆盖率取自各系统的 `go test -short -count=1 -coverpkg=peertty/...`。macOS 分支覆盖率由 4750/5432（87.44%）提高到 4796/5446（88.06%）。旧工具遇到回执菜单中的 `fallthrough` 会退出，因此修改前后的分支数都用修复后的工具测量。项目目标为 macOS 语句覆盖率超过 95%、分支覆盖率超过 90%。[统计与复现方法](testing.md)

## 修复与回归

- **撤销授权。** 在 `local_humble` 复现了后台等待 ICE-TCP 监听器退出、菜单无法及时确认撤销的问题。监听器现在会在授权结束时停止接收排队连接，并关闭恰好在撤销时返回的连接。修复后，X11 和 Wayland 的菜单撤销流程各连续通过 5 次。[监听器回归](../internal/transport/peer_lifecycle_test.go)
- **剪贴板。** 混合桌面会检查 Wayland 服务是否可以连接。覆盖了套接字缺失、路径误指向普通文件或目录、合成器退出后遗留套接字，以及两套桌面均可用的情况。粘贴操作在读取前和读取后检查取消状态。[桌面回归](../internal/console/clipboard_linux_test.go) · [粘贴取消用例](../internal/console/clipboard_fallback_test.go)
- **原生平台。** Windows 使用真实管道验证回执菜单保留 SSH 的第一行输入，并用独立子进程验证监听端口和已连接客户端的归属。新增用例还覆盖授权租约释放、状态文件异常、握手中撤销和临时 SSH 进程的截止时间。[Windows 输入用例](../internal/console/input_windows_test.go) · [Windows 端口用例](../internal/localssh/listener_windows_test.go)

## 集成结果

三台 Linux 都通过了 Xvfb 和无显示器 Sway 下的剪贴板与菜单测试。独立客户端读出的回执与菜单全文逐字节一致。两台 Lima 还分别通过了现有 sshd 旁创建临时登录、核对主机公钥并执行 `id -un` 的用例。

在两台 Lima 的双 NAT 高延迟丢包网络中，最终二进制通过 `lab/ctl menu-check --revoke`。两端均选中 `udp srflx/srflx`，打开两个真实 SSH 终端。撤销后两个终端关闭，新连接被拒绝，两次已完成的写入都得到保留，原有 sshd 继续运行。[双机实验](../lab/README.md)

CI 的测试矩阵包含 Linux amd64、Linux arm64、macOS 和 Windows，Linux 桌面任务覆盖两种架构。全部工作流通过 actionlint 1.7.12。本次记录来自对应机器上执行的 CI 步骤，GitHub 托管运行记录由后续工作流触发生成。[测试工作流](../.github/workflows/test.yml)
