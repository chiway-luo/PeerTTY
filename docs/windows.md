# Windows 使用手册

## 安装和启动

在“设置 → 系统 → 系统信息”查看系统类型。x64 下载 `PeerTTY-Windows-x64.msi`，ARM64 下载 `PeerTTY-Windows-ARM64.msi`。v0.6.6 的 MSI 尚无发行者签名，从正式 Release 下载并核对 SHA-256 后，双击安装到当前用户的 `%LOCALAPPDATA%\Programs\PeerTTY`。[获取安装包与校验和](install.md#获取安装包)

在开始菜单搜索 **PeerTTY** 即可打开终端菜单。也可以关闭已有的 Windows Terminal 和 PowerShell 窗口，重新打开后输入以下命令。

```powershell
peertty
```

每次配对时临时生成会话密钥，同一镜像复制的设备也能互连。

## 用 Windows 控制另一台设备

1. 两端打开 PeerTTY，请对方选 `2` 并把邀请私发给你。在 Windows Terminal 或 PowerShell 中粘贴邀请并回车，或输入 `/paste` 读取剪贴板。收到文件时选 `1` 并输入文件路径。
2. 输入单独收到的一次性配对码，核对被控设备名，回车采用邀请中的账号。要使用已有 SSH 凭据，可在账号栏输入 `/ssh`。
3. 在回执页按回车复制，切回原私聊，按 **Ctrl+V** 粘贴发送。与设备方核对会话指纹。对方输入 `y` 批准且直连建立后，当前窗口自动登录 SSH。中途返回菜单可用 `/receipt` 找回回执。

在新的 PowerShell 窗口运行 `peertty link` 可再开一个终端。`peertty cp` 和 `peertty sftp` 用于传输文件，Agent 也能从 PowerShell 运行远端命令。[Agent 远程调试示例](usage.md#用-agent-远程调试)

## 让对方控制这台 Windows 设备

1. 选 `2 允许被控制`。已有回环 SSH 服务时直接进入配对。若 22 关闭，按菜单提示检查临时服务。选“在管理员窗口打开 PeerTTY”后，完成 Windows 授权，再在新窗口选 `2`，原设备身份会随窗口保留。
2. 菜单会先显示正在检查的 SSH 组件。缺少 OpenSSH Client 或 Server 时，可选 `1` 安装、`2` 重新检查或 `0` 返回。选安装后按 Windows 的权限提示继续。安装服务端可能创建系统防火墙规则。首次使用且缺少系统配置时，可从菜单打开服务管理器，由管理员启动 **OpenSSH SSH Server** 完成初始化，再回到菜单复查。[Windows OpenSSH 配置](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration)
3. 选择 **1–24 小时** 或如 `30m`，直接回车采用当前默认时长（初始为 1 小时）。把邀请通过私聊发给对方，再通过电话或另一条已核实身份的渠道单独交付配对码。邀请会尝试自动复制，也可输入 `c` 复制或 `v` 显示。
4. 粘贴回执或输入 `p`，核对控制设备名和授权范围，再输入 `y`。使用临时密钥时可登录页面列出的账号。选择系统 SSH 时，可登录账号由本机 SSH 策略决定。对方可在有效期内打开多个 SSH 终端或传输文件。
5. 关闭菜单后授权继续计时。重新运行 `peertty` 可看到状态与终端数，`/host` 回到被控面板。面板中按 `q`，或在任意终端运行 `peertty revoke`，可撤销并断开全部窗口。

普通本地账号能否使用本次公钥登录，取决于本机 Windows OpenSSH 的有效配置。管理员窗口、域账号或集中管理公钥的策略使用已有 SSH 凭据。[Windows OpenSSH 账号配置](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration)

Windows 被控端按 Windows 账号和 UAC 策略处理管理员操作。用 Windows 控制 Linux 或 macOS 时，可以从 PowerShell 运行 `peertty link -t -- sudo -l` 查看远端账号允许的命令。如果目标机提示验证，就在这个终端输入密码。[交互终端和 Agent 的用法](usage.md#用普通账号运行管理员命令)

## 两端都在私网时

两端各选 `4 网络自检`。如映射为 0，可在主菜单选 `3 → 1` 更换当前网络可达的 STUN 地址，再选 `4`。双方批准配对后可看到实际连接路径。[双 NAT 常见提示](usage.md#两端都在私网时)

## 升级和卸载

先用 `peertty revoke` 结束活动授权并退出菜单，双击同架构的新版 `.msi`，重新打开终端运行 `peertty --version`。卸载可在“设置 → 应用 → 已安装的应用”中找到 **PeerTTY** 并选择“卸载”。双方升级到兼容版本后发起新授权。
