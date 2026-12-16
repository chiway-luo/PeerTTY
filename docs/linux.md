# Linux 使用手册

## 通过 APT 安装

Debian 12、Ubuntu 22.04 及更新版本可添加 PeerTTY 软件源，支持 amd64 和 arm64。首次安装运行以下命令。

```sh
curl -fsSLo peertty.sources https://chiway-luo.github.io/PeerTTY/peertty.sources &&
sudo install -m 0644 peertty.sources /etc/apt/sources.list.d/peertty.sources &&
sudo apt update &&
sudo apt install peertty
```

软件源配置内嵌 APT 公钥，指纹为 `CA3D 08AE 398A 9873 A155 6DA9 0CDE C356 2B01 5AED`。运行 `peertty --version` 查看已安装版本。[软件源配置](https://chiway-luo.github.io/PeerTTY/peertty.sources)

## 安装和启动

安装完成后，在任意终端运行以下命令即可打开菜单。

```sh
peertty
```

输入 `1` 控制设备，`2` 允许被控制，`5` 单独检查本机被控条件，`0` 退出。每次配对时临时生成会话密钥，同一镜像复制的设备也能互连。

手动安装 DEB 时，从 Release 下载对应架构的软件包，在下载目录运行 `sudo apt install "./peertty_$(dpkg --print-architecture).deb"`。[获取安装包](install.md#获取安装包)

### 验签并安装 RPM

Fedora / RHEL 用户运行 `uname -m` 确认架构，下载对应的 `peertty.x86_64.rpm` 或 `peertty.aarch64.rpm`，再下载同版 `peertty-rpm.asc`。首次安装时，在下载目录运行 `gpg --show-keys --with-fingerprint ./peertty-rpm.asc`，核对发行主钥指纹 **EF6D 3246 97FD 1C2C 5DFA F8DB 1F00 A1E4 EE0C 0DC5**，然后执行以下命令。[最新版安装包和公钥](https://github.com/chiway-luo/PeerTTY/releases/latest)

```sh
sudo rpmkeys --import ./peertty-rpm.asc
rpmkeys --define '_pkgverify_level all' --checksig "./peertty.$(uname -m).rpm"
sudo dnf --setopt=localpkg_gpgcheck=1 install "./peertty.$(uname -m).rpm"
```

### 使用单文件程序

将对应架构的单文件程序复制到本机。x86-64 可用 `chmod +x peertty-linux-amd64` 后直接运行 `./peertty-linux-amd64`，ARM64 将文件名改为 `peertty-linux-arm64`。要安装到系统路径，x86-64 运行 `sudo install -m 0755 peertty-linux-amd64 /usr/local/bin/peertty`，ARM64 将文件名改为 `peertty-linux-arm64`。[构建单文件程序](install.md#构建安装包)

## 用 Linux 控制另一台设备

1. 请被控方运行 PeerTTY，选 `2` 并把邀请私发给你。粘贴邀请并回车，或输入 `/paste` 读取剪贴板。收到文件时选 `1` 并输入文件路径。
2. 核对被控设备名，回车采用邀请中的账号。进入回执页后，输入 `c` 再按回车，看到“已复制到系统剪贴板”就切到同一私聊，按 `Ctrl+V` 粘贴发送。与对方核对本次会话指纹。对方输入 `y` 批准后，直连成功即打开 SSH。仅系统模式的邀请允许输入 `/ssh` 改用已有凭据。
3. 在新窗口运行 `peertty link` 可再开一个终端，运行 `peertty cp` / `peertty sftp` 可传输文件。输入 `exit` 关闭当前窗口。Agent 可用同一份授权查询远端服务并取回日志。[Agent 远程调试示例](usage.md#用-agent-远程调试)

## 允许对方控制这台 Linux 设备

1. 用普通账号运行 `peertty`，选 `2 允许被控制`，确认「内置 SSH 已就绪」旁的账号。无需安装或启动 sshd。交互终端需要可用的 shell 和伪终端。
2. 设置授权时长，例如 `30m`。回车使用默认时长，初始为 1 小时。把邀请私发给控制方。按 `c` 可重新复制，`v` 显示全文。
3. 粘贴回执或输入 `p`。通过电话等可信渠道逐组核对会话指纹。确认设备和授权账号后输入 `y`。对方可以该账号的权限执行命令和读写文件。
4. 关闭菜单后授权仍然有效。回到被控面板按 `q`，或在新窗口运行 `peertty revoke`，可结束全部终端和文件传输。

需要指定其他账号或端口时，请在发邀请前[切到系统模式](usage.md#选择-ssh-模式)。系统模式才会检查本机 OpenSSH、主机密钥和服务端口。

桌面 Linux 优先直接写入 Wayland 或 X11 剪贴板，也可使用已安装的 `wl-copy`、`xclip` 或 `xsel`。在 Ubuntu 终端接收邀请或回执时可按 `Ctrl+Shift+V`，再按回车。若显示“终端未确认复制”且无法粘贴，输入 `v` 再回车，手动复制含首尾标记的全文，或用 `d` 找到文件发送。

同一设备同一时间只能占用一个角色。已有被控授权时，再选 `2` 可回到原邀请。要换控制方或切换角色，先执行 `peertty revoke`。

在连接中输入 `sudo -l` 可查看该账号获准的命令。执行命令时若 sudo 提示验证，在这个 SSH 窗口输入密码。[交互终端和 Agent 的用法](usage.md#用普通账号运行管理员命令)

## 双私网诊断

两端各选 `4 网络自检`。使用 VPN 时，`auto` 会尝试绑定各网卡，在支持的系统上向本机 systemd-resolved 逐网卡查询。若 `eth0` 和 VPN 都发了请求却没有映射，先核对宿主机出口和 UDP 回包。在菜单 `3 → 1` 可指定其他可达的 STUN 服务。批准后以实际建立的直连路径为准。[双 NAT 常见提示](usage.md#两端都在私网时) · [双 Linux 靶机复现](../lab/README.md)

## 升级和卸载

升级前用 `peertty revoke` 结束活动授权并退出菜单。已添加 APT 软件源的设备运行以下命令。

```sh
sudo apt update &&
sudo apt install --only-upgrade peertty &&
peertty --version
```

使用本地安装包时，在新版安装包目录重新执行对应的安装命令。双方升级后发起新授权。卸载时，Debian / Ubuntu 运行 `sudo apt remove peertty`，Fedora / RHEL 运行 `sudo dnf remove peertty`。

单文件安装沿用相同的 `install` 命令覆盖程序，卸载时运行 `sudo rm /usr/local/bin/peertty`。
