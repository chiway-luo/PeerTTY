# 运行测试

在项目根目录使用 Go 1.25 或更新版本运行单元测试，生成语句覆盖率报告。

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
