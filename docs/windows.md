# Windows 使用手册

## 安装和启动

使用 0.7.11 单文件版时，双击对应架构的 EXE 即可打开菜单。也可在该目录打开 PowerShell，x64 运行 `.\peertty-windows-amd64.exe`，ARM64 运行 `.\peertty-windows-arm64.exe`。下文中的 `peertty` 换成对应文件名即可。用 `--version` 核对版本。

使用 MSI 安装时，在“设置 → 系统 → 系统信息”查看系统类型。x64 下载 `PeerTTY-Windows-x64.msi`，ARM64 下载 `PeerTTY-Windows-ARM64.msi`。当前的 MSI 尚无发行者签名，从正式 Release 下载并核对 SHA-256 后，双击安装到当前用户的 `%LOCALAPPDATA%\Programs\PeerTTY`。[获取安装包与校验和](install.md#获取安装包) · [Code signing policy](code-signing.md) · [隐私政策](privacy.md)

在开始菜单搜索 **PeerTTY** 即可打开终端菜单。也可以关闭已有的 Windows Terminal 和 PowerShell 窗口，重新打开后输入以下命令。

```powershell
peertty
```

每次配对时临时生成会话密钥，同一镜像复制的设备也能互连。

## 用 Windows 控制另一台设备

1. 两端打开 PeerTTY，请对方选 `2` 并把邀请私发给你。在 Windows Terminal 或 PowerShell 中粘贴邀请并回车，或输入 `/paste` 读取剪贴板。收到文件时选 `1` 并输入文件路径。
2. 核对被控设备名，回车采用邀请中的账号。仅系统模式的邀请允许输入 `/ssh` 改用已有凭据。
3. 在回执页按回车复制，切回原私聊，按 **Ctrl+V** 粘贴发送。与设备方核对会话指纹。对方输入 `y` 批准且直连建立后，当前窗口自动登录 SSH。中途返回菜单可用 `/receipt` 找回回执。

在新的 PowerShell 窗口运行 `peertty link` 可再开一个终端。`peertty cp` 和 `peertty sftp` 用于传输文件，Agent 也能从 PowerShell 运行远端命令。[Agent 远程调试示例](usage.md#用-agent-远程调试)

## 让对方控制这台 Windows 设备

在普通 PowerShell 窗口启动，远端使用当前账号的普通权限。需要让对方以管理员身份操作时，右键 PowerShell，选“以管理员身份运行”，按 Windows 提示确认。**在管理员窗口批准连接后，对方能以管理员权限执行命令和读写文件。**

1. 运行 `peertty`，选 `2 允许被控制`，核对账号和权限。无需安装 OpenSSH 或启动 sshd。
2. 设置授权时长，例如 `30m`。回车使用默认时长，初始为 1 小时。把邀请私发给控制方。按 `c` 可重新复制，`v` 显示全文。
3. 粘贴回执或输入 `p`。通过电话等可信渠道逐组核对会话指纹。确认设备、账号和权限后输入 `y`。如果看到「管理员权限」而你只想给普通权限，按 `q` 撤销，再从普通窗口发邀请。
4. 关闭菜单后授权仍然有效。回到被控面板按 `q`，或运行 `peertty revoke`，可结束全部终端和文件传输。管理员授权请用同一账号的管理员窗口查看和撤销。

内置被控端需要 Windows 10 1809 或更新版本提供的 ConPTY 和 Windows PowerShell。需要已有 SSH 凭据、其他账号或企业登录策略时，请在发邀请前[切到系统模式](usage.md#选择-ssh-模式)。此模式才会检查 OpenSSH 组件和端口。安装系统 SSH 服务可能创建防火墙规则。[Windows OpenSSH 配置](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration)

更换窗口不会改变已发出邀请的权限。要改用另一种权限，请先撤销旧授权，再从对应窗口重新发邀请。[Windows 的权限说明](https://learn.microsoft.com/zh-cn/windows/security/application-security/application-control/user-account-control/how-it-works)

用 Windows 控制 Linux 或 macOS 时，可以从 PowerShell 运行 `peertty link -t -- sudo -l` 查看远端账号允许的命令。如果目标机提示验证，就在这个终端输入密码。[交互终端和 Agent 的用法](usage.md#用普通账号运行管理员命令)

## 两端都在私网时

两端各选 `4 网络自检`。如映射为 0，可在主菜单选 `3 → 1` 更换当前网络可达的 STUN 地址，再选 `4`。双方批准配对后可看到实际连接路径。[双 NAT 常见提示](usage.md#两端都在私网时)

切换 Wi-Fi 后如果一直显示「正在重连」，在两端运行 `peertty status`，对照[换网状态说明](usage.md#换网后继续使用终端)检查回程。

## 升级和卸载

先用 `peertty revoke` 结束活动授权并退出菜单，双击同架构的新版 `.msi`，重新打开终端运行 `peertty --version`。卸载可在“设置 → 应用 → 已安装的应用”中找到 **PeerTTY** 并选择“卸载”。双方升级到兼容版本后发起新授权。
