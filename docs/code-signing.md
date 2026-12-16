# Code signing policy

PeerTTY 的 Windows EXE 和 MSI 目前没有 Authenticode 发行者签名。请从 [GitHub Releases](https://github.com/chiway-luo/PeerTTY/releases/latest) 获取安装包和同版 `SHA256SUMS`，按[安装指南](install.md#获取安装包)核对下载内容。校验和用于比对文件内容，无法单独证明发行者身份。

## 维护与审批

[chiway-luo](https://github.com/chiway-luo) 负责向主仓库提交代码、审核外部贡献和批准发布。审核范围包括程序源码、打包脚本和 GitHub Actions 工作流。项目目前由同一位维护者承担这些职责。

## Windows

从 0.6.7 起，[打包脚本](../packaging/build.py) 为 x64 和 ARM64 的 `peertty.exe` 写入产品名 `PeerTTY` 及与安装包一致的产品版本和文件版本。在 PowerShell 中可用以下命令分别查看版本信息和签名状态。

```powershell
$exe = (Get-Command peertty.exe).Source
(Get-Item $exe).VersionInfo | Select-Object ProductName, ProductVersion, FileVersion
Get-AuthenticodeSignature -FilePath $exe | Select-Object Status, SignerCertificate
```

项目尚未接入 SignPath。按 [SignPath Foundation 的开源项目条件](https://signpath.org/terms)，如获批准，维护者将使用多因素认证，只提交可追溯到公开源码的自动构建产物。每次签名须由维护者核对提交、构建记录、产品名、版本和文件范围并手动批准。签名完成后重新计算校验和，在发布页标注签名服务和证书来源。

## 其他平台

macOS 的命令行程序使用本地临时签名，PKG 尚无 Apple Developer ID Installer 签名。Linux 正式发布的 RPM 使用项目发行密钥签名，APT 使用签名仓库索引。[Linux 验签方法](linux.md)

[隐私政策](privacy.md)列出了网络探测所用的服务、发送的信息和关闭选项。
