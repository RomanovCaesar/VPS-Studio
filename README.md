[English](/README.md) | [中文](/README_zh-CN.md)

<h1 align="center">
  <img src="logo.png" alt="VPS Studio" width="200">
  <br>VPS Studio<br>
</h1>

<div align="center">
  <strong>A modern, fast, fully local SSH client and server manager for Windows and macOS.</strong>
</div>
<br>

<div align="center">
  <a href="https://github.com/RomanovCaesar/VPS-Studio/releases/latest"><img src="https://img.shields.io/github/v/release/RomanovCaesar/VPS-Studio?style=flat-square" alt="Latest release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS-blue?style=flat-square" alt="Platform: Windows | macOS" />
  <img src="https://img.shields.io/badge/Framework-Tauri%202-ffc131?style=flat-square" alt="Framework: Tauri 2" />
  <img src="https://img.shields.io/badge/Language-Rust%20%26%20JavaScript-orange?style=flat-square" alt="Language: Rust/JS" />
  <img src="https://img.shields.io/badge/License-CC%20BY--NC--SA%204.0-lightgrey?style=flat-square" alt="License: CC BY-NC-SA 4.0" />
</div>

<br>

<p align="center">
  <img src="assets/screenshots/workspace.png" alt="SSH workspace: system monitor, terminal and SFTP file browser" width="100%">
</p>

VPS Studio combines a Termius-style host manager with a FinalShell-style workspace: a terminal, a live system monitor, an SFTP file browser and a command panel, all in one window. There's no account and no cloud sync. Your hosts, keys and passwords stay on your computer, encrypted.

## 📸 Screenshots

<table>
  <tr>
    <td width="50%"><img src="assets/screenshots/hosts.png" alt="Hosts and groups"></td>
    <td width="50%"><img src="assets/screenshots/commands.png" alt="Command panel with snippet packages"></td>
  </tr>
  <tr>
    <td align="center"><b>Hosts and groups</b></td>
    <td align="center"><b>Command panel and snippets</b></td>
  </tr>
  <tr>
    <td width="50%"><img src="assets/screenshots/keychain.png" alt="Keychain and key generator"></td>
    <td width="50%"><img src="assets/screenshots/host-editor.png" alt="Host details editor"></td>
  </tr>
  <tr>
    <td align="center"><b>Keychain and identities</b></td>
    <td align="center"><b>Host details</b></td>
  </tr>
</table>

## 📢 What's New in v0.3.4

- **Encrypted vault:** saved passwords, passphrases and private keys are encrypted with AES-256-GCM. The key is kept in Windows Credential Manager or the macOS Keychain.
- **One connection per server:** the terminal, SFTP, the monitor and commands share a single SSH connection, so the monitor no longer logs in every few seconds.
- **Resizable workspace:** drag the dividers to resize the monitor panel and the file panel. Double-click a divider to reset it.
- **Safer by default:** downloaded scripts and programs open in a text editor instead of running, edit conflicts are detected before uploading, and Shell History skips commands that contain passwords.

See the [release notes](https://github.com/RomanovCaesar/VPS-Studio/releases) for the full history.

## 🚀 Features

### Hosts and credentials
- **Hosts and groups:** organize servers into nested groups, give a group shared credentials, and drag hosts between groups. Each host shows its operating system's icon.
- **Keychain:** generate `Ed25519`, `ECDSA` or `RSA` keys, or import existing private keys.
- **Identities:** pair a username with a key or password once, then reuse it on any number of hosts.
- **Host key verification:** every connection checks the server's key against Known Hosts. A changed key is refused before any password or key is sent. You can import your existing `~/.ssh/known_hosts`.

### SSH workspace
- **Terminal:** a full xterm.js terminal, with automatic reconnect and keepalive.
- **System monitor:** CPU, memory, swap, load, uptime, disks, live network speed per interface, and latency.
- **SFTP file browser:** browse and create folders, rename and delete files, and change permissions. Open a remote file, edit it locally, and VPS Studio notices your changes and offers to upload them. If the file changed on the server meanwhile, it asks before overwriting.
- **Command panel:** organize snippets into packages and double-click one to send it. The command editor sends multi-line scripts.
- **Shell History:** keeps the commands you ran, leaving out any that contain a password or token.

### Local and private
- **No account, no cloud:** everything is stored on your computer.
- **Local terminal:** open PowerShell (Windows) or your default shell (macOS) in a real terminal (ConPTY / pseudo-terminal).
- **Six languages:** English, 简体中文, 繁體中文, 日本語, Русский and Español.
- **Lightweight:** a Rust backend on Tauri 2 that uses the system WebView, not a bundled browser.

## 📦 Installation

Download the latest version from the [Releases page](https://github.com/RomanovCaesar/VPS-Studio/releases/latest).

| Platform | Installer | Portable |
|---|---|---|
| Windows x64 | `VPS-Studio-vX.Y.Z-windows-x64-Setup.exe` | `VPS-Studio-vX.Y.Z-windows-x64-Portable.zip` |
| Windows ARM64 | `VPS-Studio-vX.Y.Z-windows-arm64-Setup.exe` | `VPS-Studio-vX.Y.Z-windows-arm64-Portable.zip` |
| macOS Apple Silicon | `VPS-Studio-vX.Y.Z-macos-arm64-Setup.dmg` | `VPS-Studio-vX.Y.Z-macos-arm64-Portable.zip` |
| macOS Intel | `VPS-Studio-vX.Y.Z-macos-x64-Setup.dmg` | `VPS-Studio-vX.Y.Z-macos-x64-Portable.zip` |

- **Installer:** installs VPS Studio and adds shortcuts. On Windows, uninstall it from Settings → Apps.
- **Portable:** unzip and run. Nothing is installed. Windows 10/11 already include the WebView2 runtime it needs.

> The builds are not code-signed.
> - **Windows:** if SmartScreen appears, click **More info → Run anyway**.
> - **macOS:** if the app won't open the first time, right-click it and choose **Open**, or run `xattr -dr com.apple.quarantine "/Applications/VPS Studio.app"`.

## 📖 Quick Start

1. **Add a key (optional):** open **Keychain**, then generate a new key or import an existing private key.
2. **Create an identity (optional):** in **Keychain**, choose **New Identity** and pair a username such as `root` with a key or password.
3. **Add a host:** on the **Hosts** page, click **New host**, enter the address, and choose an identity or enter the credentials directly.
4. **Connect:** double-click the host. The first time, confirm the server's fingerprint. VPS Studio saves it and checks it on every later connection.

## 🔒 Data and Security

- Host settings are stored in `hosts.json` and `known_hosts.json` in your user config folder (`%APPDATA%\vps-studio` on Windows, `~/Library/Application Support/vps-studio` on macOS).
- Passwords, passphrases and private keys are stored separately in `vault.bin`, encrypted with AES-256-GCM. The vault key is stored in the system's credential store.
- Private keys are only decrypted in memory when you connect. They are never written to a temporary file.

## 🛠 Building from Source

You need the stable [Rust](https://rustup.rs/) toolchain, plus:
- **Windows:** Visual Studio Build Tools with the **Desktop development with C++** workload.
- **macOS:** the Xcode Command Line Tools (`xcode-select --install`).

```bash
cargo build --release
```

The app is built to `target/release/vps-studio` (`vps-studio.exe` on Windows). The front end in `ui/` is plain HTML, CSS and JavaScript, so it needs no separate build step.

On Windows, run the build from PowerShell or a Developer Command Prompt. In Git Bash, `/usr/bin/link` can be picked up instead of the MSVC linker.

Run the tests with:

```bash
cargo test --release
```

## 👨‍💻 Tech Stack

- **Front end:** HTML, CSS and vanilla JavaScript, with a Material Design 3 style
- **Backend:** Rust and Tauri 2
- **SSH and SFTP:** russh and russh-sftp
- **Terminal:** xterm.js, with ConPTY / pseudo-terminals for the local terminal
- **Encryption:** ring (AES-256-GCM) and keyring (system credential store)
- **Windows installer:** Inno Setup

## 📄 License

This project is licensed under the **Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International (CC BY-NC-SA 4.0)** License.

- **Attribution (BY)**: You must give appropriate credit, provide a link to the license, and indicate if changes were made.
- **NonCommercial (NC)**: You may not use the material for commercial or profit-making purposes.
- **ShareAlike (SA)**: If you remix, transform, or build upon the material, you must distribute your contributions under the same license as the original.

See the [LICENSE](LICENSE) file for the full license text.

---
<div align="center">
  <b>Copyright &copy; 2026 Caesars Network LLC. All rights reserved.</b>
</div>
