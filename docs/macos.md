# macOS 使用手册

## 安装和启动

使用 0.7.11 单文件版时，在文件所在目录运行 `./peertty-macos-universal`。下文中的 `peertty` 换成该路径即可。

选择安装包时，Apple 芯片和 Intel 共用 `PeerTTY-macOS.pkg`。当前的 PKG 尚无 Apple Developer ID Installer 签名，从正式 Release 下载并核对 SHA-256 后，双击安装，完成后打开“终端”。[获取安装包与校验和](install.md#获取安装包)

```sh
peertty
```

每次配对时临时生成会话密钥，同一镜像复制的设备也能互连。

仅给当前用户安装时，将 [用户安装脚本](../packaging/install-macos-user.sh) 与同一版本的 `.pkg` 放在一起，在该目录运行 `sh install-macos-user.sh`。程序会安装到 `~/.local/bin/peertty`。如果终端提示找不到命令，可直接运行 `"$HOME/.local/bin/peertty"`。要在每个新终端输入短命令，使用默认 zsh 的用户可将 `export PATH="$HOME/.local/bin:$PATH"` 加入自己的 `~/.zprofile`，然后重新打开终端。

## 在 Mac 上控制另一台设备

1. 两端打开 PeerTTY，请对方选 `2` 并把邀请私发给你。在 Mac 终端按 **⌘V** 粘贴并回车，或输入 `/paste` 读取剪贴板。收到文件时选 `1` 并输入文件路径。
2. 核对被控设备名，回车采用邀请中的账号。仅系统模式的邀请允许输入 `/ssh` 改用已有凭据。
3. 在回执页按回车复制，用 **⌘V** 粘贴到原私聊发回。与设备方核对会话指纹。对方输入 `y` 批准且直连建立后，当前窗口自动登录 SSH。中途返回菜单可用 `/receipt` 找回回执。

在新窗口运行 `peertty link` 可再开一个终端。`peertty cp` 和 `peertty sftp` 用于传输文件，Agent 可通过 `peertty link -- 命令` 获取远端输出和退出码。[Agent 远程调试示例](usage.md#用-agent-远程调试)

## 让对方控制这台 Mac

1. 用普通账号在终端运行 `peertty`，选 `2 允许被控制`，确认「内置 SSH 已就绪」旁的账号。无需打开“远程登录”。
2. 设置授权时长，例如 `30m`。回车使用默认时长，初始为 1 小时。把邀请私发给控制方。按 `c` 可重新复制，`v` 显示全文。
3. 粘贴回执或输入 `p`。通过电话等可信渠道逐组核对会话指纹。确认设备和授权账号后输入 `y`。对方可以该账号的权限执行命令和读写文件。
4. 关闭菜单后授权仍然有效。回到被控面板按 `q`，或在新窗口运行 `peertty revoke`，可结束全部终端和文件传输。

需要系统认证时先[切到系统模式](usage.md#选择-ssh-模式)。使用 Mac 的“远程登录”服务时，请检查“系统设置 → 通用 → 共享 → 远程登录”中的用户权限。[Apple 远程登录说明](https://support.apple.com/guide/mac-help/allow-a-remote-computer-to-access-your-mac-mchlp1066/mac)

在已连接的终端输入 `sudo -l` 可查看权限，sudo 要求验证时在该窗口输入密码。[从单条命令调用 sudo](usage.md#用普通账号运行管理员命令)

## 两边都在路由器后面

两端各选 `4 网络自检`。VPN 开启时可保留 `auto`，查看“取得 STUN 映射的网卡”和“同一源端口复测”。若 Wi‑Fi 已取得映射，系统默认出口仍可能超时。批准后以实际建立的直连路径为准。[双 NAT 常见提示](usage.md#两端都在私网时)

切换 Wi-Fi 后如果一直显示「正在重连」，在两端运行 `peertty status`，对照[换网状态说明](usage.md#换网后继续使用终端)检查回程。

## 升级和卸载

先用 `peertty revoke` 结束活动授权并退出菜单，按首次使用的安装方式升级或卸载。升级后用 `peertty --version` 核对版本。双方升级到兼容版本后发起新授权。

| 命令位置 | 升级 | 卸载 |
| --- | --- | --- |
| `/usr/local/bin/peertty` | 双击新版 `.pkg` | 删除系统命令入口和程序，然后移除两份安装收据，见下方命令。 |
| `~/.local/bin/peertty` | 在新版安装包目录运行 `sh install-macos-user.sh` | 运行 `rm "$HOME/.local/bin/peertty"` |

<details>
<summary>卸载系统安装版</summary>

```sh
sudo rm /usr/local/bin/peertty /Library/PeerTTY/peertty
sudo rmdir /Library/PeerTTY
sudo pkgutil --forget io.peertty.cli
sudo pkgutil --forget io.peertty.core
```

如果曾在当前用户版的菜单里加装系统版，完整卸载时按表中两行分别移除。设备身份保存在用户目录。

</details>
