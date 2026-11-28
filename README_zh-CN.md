[English](/README.md) | [中文](/README_zh-CN.md)

<h1 align="center">
  <img src="logo.png" alt="VPS Studio" width="200">
  <br>VPS Studio<br>
</h1>

<div align="center">
  <strong>一款现代、快速、数据完全保存在本地的 SSH 客户端与服务器管理工具，支持 Windows 和 macOS。</strong>
</div>
<br>

<div align="center">
  <a href="https://github.com/RomanovCaesar/VPS-Studio/releases/latest"><img src="https://img.shields.io/github/v/release/RomanovCaesar/VPS-Studio?style=flat-square" alt="最新版本" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS-blue?style=flat-square" alt="Platform: Windows | macOS" />
  <img src="https://img.shields.io/badge/Framework-Tauri%202-ffc131?style=flat-square" alt="Framework: Tauri 2" />
  <img src="https://img.shields.io/badge/Language-Rust%20%26%20JavaScript-orange?style=flat-square" alt="Language: Rust/JS" />
  <img src="https://img.shields.io/badge/License-CC%20BY--NC--SA%204.0-lightgrey?style=flat-square" alt="License: CC BY-NC-SA 4.0" />
</div>

<br>

<p align="center">
  <img src="assets/screenshots/workspace-zh.png" alt="SSH 工作区：系统监控、终端和 SFTP 文件管理" width="100%">
</p>

VPS Studio 把 Termius 风格的主机管理和 FinalShell 风格的工作区结合在一起：终端、实时系统监控、SFTP 文件管理和命令面板都在同一个窗口里。不需要注册账号，也没有云同步，你的主机、密钥和密码都加密保存在自己的电脑上。

## 📸 截图

<table>
  <tr>
    <td width="50%"><img src="assets/screenshots/hosts-zh.png" alt="主机和群组"></td>
    <td width="50%"><img src="assets/screenshots/commands-zh.png" alt="命令面板和代码片段包"></td>
  </tr>
  <tr>
    <td align="center"><b>主机和群组</b></td>
    <td align="center"><b>命令面板和代码片段</b></td>
  </tr>
  <tr>
    <td width="50%"><img src="assets/screenshots/keychain-zh.png" alt="密钥串和生成密钥"></td>
    <td width="50%"><img src="assets/screenshots/host-editor-zh.png" alt="主机详情编辑"></td>
  </tr>
  <tr>
    <td align="center"><b>密钥串和身份</b></td>
    <td align="center"><b>主机详情</b></td>
  </tr>
</table>

## 📢 v0.3.4 更新内容

- **加密保险库：** 保存的密码、密钥口令和私钥使用 AES-256-GCM 加密，密钥存放在 Windows 凭据管理器或 macOS 钥匙串中。
- **每台服务器只用一个连接：** 终端、SFTP、系统监控和命令执行共用同一个 SSH 连接，系统监控不会再每隔几秒就登录一次。
- **可调整的工作区：** 拖动分隔线即可调整监控面板和文件面板的大小，双击分隔线恢复默认。
- **默认更安全：** 下载的脚本和程序会用文本编辑器打开，不会被运行；上传前会检测编辑冲突；Shell 历史不再记录包含密码的命令。

完整的更新记录请查看 [Releases 页面](https://github.com/RomanovCaesar/VPS-Studio/releases)。

## 🚀 功能

### 主机和凭据
- **主机和群组：** 用多级群组整理服务器，可以给群组设置共用的登录凭据，拖动主机就能换群组。每台主机会显示对应系统的图标。
- **密钥串：** 生成 `Ed25519`、`ECDSA` 或 `RSA` 密钥，也可以导入已有的私钥。
- **身份：** 把用户名和密钥（或密码）绑定一次，就能在任意多台主机上重复使用。
- **主机密钥校验：** 每次连接都会把服务器的密钥和"已知主机"进行比对。密钥一旦改变，会在发送任何密码或密钥之前拒绝连接。支持导入已有的 `~/.ssh/known_hosts`。

### SSH 工作区
- **终端：** 完整的 xterm.js 终端，支持断线自动重连和保活。
- **系统监控：** CPU、内存、交换空间、负载、运行时间、磁盘挂载、各网卡的实时网速以及延迟。
- **SFTP 文件管理：** 浏览和新建文件夹，重命名、删除文件，修改权限。打开远程文件在本地编辑后，VPS Studio 会发现改动并提示上传；如果文件在这期间被服务器上的其他人或程序改过，会先询问再覆盖。
- **命令面板：** 把代码片段分类放进不同的包里，双击即可发送；命令编辑器可以发送多行脚本。
- **Shell 历史：** 记录执行过的命令，包含密码或令牌的命令不会被记录。

### 本地优先、保护隐私
- **无需账号、没有云端：** 所有数据都保存在你自己的电脑上。
- **本地终端：** 在真正的终端（ConPTY / 伪终端）里打开 PowerShell（Windows）或默认 Shell（macOS）。
- **六种语言：** English、简体中文、繁體中文、日本語、Русский、Español。
- **轻量：** Rust 后端 + Tauri 2，使用系统自带的 WebView，不需要内置浏览器。

## 📦 安装

前往 [Releases 页面](https://github.com/RomanovCaesar/VPS-Studio/releases/latest) 下载最新版本。

| 平台 | 安装版 | 便携版 |
|---|---|---|
| Windows x64 | `VPS-Studio-vX.Y.Z-windows-x64-Setup.exe` | `VPS-Studio-vX.Y.Z-windows-x64-Portable.zip` |
| Windows ARM64 | `VPS-Studio-vX.Y.Z-windows-arm64-Setup.exe` | `VPS-Studio-vX.Y.Z-windows-arm64-Portable.zip` |
| macOS Apple Silicon | `VPS-Studio-vX.Y.Z-macos-arm64-Setup.dmg` | `VPS-Studio-vX.Y.Z-macos-arm64-Portable.zip` |
| macOS Intel | `VPS-Studio-vX.Y.Z-macos-x64-Setup.dmg` | `VPS-Studio-vX.Y.Z-macos-x64-Portable.zip` |

- **安装版：** 安装 VPS Studio 并创建快捷方式。Windows 上可以在"设置 → 应用"中卸载。
- **便携版：** 解压即可运行，不需要安装。Windows 10/11 已经自带所需的 WebView2 运行时。

> 以上安装包均未进行代码签名。
> - **Windows**：如果弹出 SmartScreen 提示，点击"更多信息 → 仍要运行"。
> - **macOS**：首次打开如果被拦截，右键点击应用选择"打开"，或者执行 `xattr -dr com.apple.quarantine "/Applications/VPS Studio.app"`。

## 📖 快速上手

1. **添加密钥（可选）：** 打开"密钥串"，生成新密钥或导入已有的私钥。
2. **创建身份（可选）：** 在"密钥串"里选择"新建身份"，把用户名（例如 `root`）和密钥或密码绑定在一起。
3. **添加主机：** 在"主机"页面点击"新建主机"，填写地址，然后选择一个身份，或者直接填写登录凭据。
4. **连接：** 双击主机即可连接。第一次连接时请确认服务器的指纹，VPS Studio 会保存它，之后每次连接都会校验。

## 🔒 数据与安全

- 主机配置保存在用户配置目录下的 `hosts.json` 和 `known_hosts.json` 中（Windows 为 `%APPDATA%\vps-studio`，macOS 为 `~/Library/Application Support/vps-studio`）。
- 密码、密钥口令和私钥单独保存在 `vault.bin` 中，使用 AES-256-GCM 加密，保险库的密钥存放在系统凭据存储里。
- 私钥只在连接时在内存中解密，不会写入临时文件。

## 🛠 从源码构建

需要安装稳定版 [Rust](https://rustup.rs/) 工具链，另外：
- **Windows：** 安装 Visual Studio Build Tools，并勾选"使用 C++ 的桌面开发"工作负载。
- **macOS：** 安装 Xcode 命令行工具（`xcode-select --install`）。

```bash
cargo build --release
```

构建结果位于 `target/release/vps-studio`（Windows 上是 `vps-studio.exe`）。`ui/` 目录下的前端是纯 HTML、CSS 和 JavaScript，不需要单独构建。

Windows 上请在 PowerShell 或"开发者命令提示符"中构建。在 Git Bash 里构建时，可能会调用到 `/usr/bin/link` 而不是 MSVC 的链接器。

运行测试：

```bash
cargo test --release
```

## 👨‍💻 技术栈

- **前端：** HTML、CSS、原生 JavaScript，Material Design 3 风格
- **后端：** Rust、Tauri 2
- **SSH 与 SFTP：** russh、russh-sftp
- **终端：** xterm.js；本地终端使用 ConPTY / 伪终端
- **加密：** ring（AES-256-GCM）、keyring（系统凭据存储）
- **Windows 安装程序：** Inno Setup

## 📄 开源协议

本项目采用 **知识共享 署名-非商业性使用-相同方式共享 4.0 国际 (CC BY-NC-SA 4.0)** 协议。

- **署名 (BY)**：你必须给出适当的署名，提供指向本协议的链接，并说明是否作了修改。
- **非商业性使用 (NC)**：你不得将本作品用于商业或营利目的。
- **相同方式共享 (SA)**：如果你对本作品进行再混合、转换或二次创作，必须以与原作品相同的协议分发你的贡献。

完整协议内容请查看 [LICENSE](LICENSE) 文件。

---
<div align="center">
  <b>Copyright &copy; 2026 Caesars Network LLC. All rights reserved.</b>
</div>
