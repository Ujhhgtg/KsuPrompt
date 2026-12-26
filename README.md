# KsuPrompt

[![CI](https://github.com/Ujhhgtg/KsuPrompt/actions/workflows/ci.yml/badge.svg)](https://github.com/Ujhhgtg/KsuPrompt/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Ujhhgtg/KsuPrompt)](https://github.com/Ujhhgtg/KsuPrompt/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Asynchronous `su` authorization notifications for official **KernelSU** (`v3.3.2+`, UAPI v7) on ARM64 Android devices.

When an unauthorized app attempts to execute `/system/bin/su`, KernelSU immediately returns `ENOENT` as usual—preserving KernelSU's stealth model. In the background, **KsuPrompt** observes the attempt via a lightweight eBPF kprobe and posts a high-priority notification with three actions: **Allow**, **Allow & Restart**, and **Ignore**. Tapping an action updates KernelSU's native policy directly, and all grants remain fully visible and revocable in the official Manager.

## Features

- **Zero target-app injection & zero companion APK**: Ships as a single KernelSU/Zygisk module ZIP with no extra installed app.
- **Universal eBPF observer**: Uses an eBPF object attached to `__arm64_sys_execve` and `__arm64_sys_execveat` with a zero-dependency ELF/BPF loader. Works on stock ARM64 GKI 5.10–6.12+ kernels without `CONFIG_FTRACE_SYSCALLS`, BTF/CO-RE, or per-KMI builds.
- **Native KernelSU profile compatibility**: Grants root through a short-lived child process that switches to the KernelSU Manager UID, writes a Manager-compatible `app_profile` v4 default root profile (`allow_su=true`, `use_default=true`, `u:r:ksu:s0`, `FLAG_KSU_NO_NEW_PRIVS`) using Manager's `pickPrimary()` shared-UID key rules, verifies readback, and tracks external Manager changes via `GET_UID_POLICY_EVENT_FD`.
- **Multi-user, Work Profile & Shared UID aware**: Handles full UIDs, binds prompts to exact installation identity, and persists upgrade-preserving ignore entries.
- **Prevents ColorOS from fucking up our notifications**: Fixes notification banner not showing up despite `HIGH` notification importance on ColorOS devices.
- **Late-load & repeated soft-reboot safe**: Supports KernelSU `late-load` and soft reboots.

## Architecture

```text
[Unauthorized app execve("/system/bin/su")]  ──► KernelSU returns ENOENT (unchanged)
                      │
                      ▼ (read-only kprobe + ringbuf)
             ksupromptd (Rust, root)
        ┌─────────────┼─────────────┐
        │             │             │
        ▼             ▼             ▼
  GET_UID_POLICY   Abstract      ksuprompt-authorize
  _EVENT_FD        Unix IPC      (forks Manager-UID child,
  (external sync)  + 32B token   GET/SET_APP_PROFILE + readback,
                      │          am force-stop / am start)
                      ▼
             ksuprompt-host (app_process, euid 1000)
                      │
                      ▼ ("activity" Binder bridge _KSP)
             ksuprompt-zygisk (Zygisk in system_server)
```

## Requirements

- **Architecture**: `arm64-v8a` (`aarch64`)
- **Kernel**: Android GKI 5.10+ (or custom Linux 5.10+ kernel with `CONFIG_BPF_SYSCALL=y`, `CONFIG_KPROBES=y`, `CONFIG_KPROBE_EVENTS=y`, `CONFIG_BPF_EVENTS=y`)
- **Android**: Android 11+ (API 30+)
- **Root**: Official KernelSU `v3.3.2+` (UAPI v7)
- **Zygisk**: Any Zygisk implementation (e.g., ZygiskNext, ReZygisk, NeoZygisk, YukiZygisk)

### Late-Load & Soft Reboot Notes

- During KernelSU `late-load`, `ksupromptd` and `ksuprompt-host` start immediately. If your Zygisk implementation supports live `system_server` late-injection (e.g., NeoZygisk), notifications work right away without rebooting.
- If your Zygisk implementation defers activation until a soft reboot (e.g., YukiZygisk), perform one KernelSU soft reboot after `late-load`; all subsequent soft reboots cleanly tear down and reinitialize both daemons.

## Installation

1. Download `ksuprompt-<version>-release-arm64.zip` (and optionally verify against its `.sha256` file) from [Releases](https://github.com/Ujhhgtg/KsuPrompt/releases).
2. Flash the ZIP in **KernelSU Manager** → **Modules**.
3. Reboot (or soft-reboot) your device.

Persistent state (ignored apps) is stored in `/data/adb/ksuprompt/ignored.json` and preserved across module upgrades. Uninstalling the module removes it.

## Building from Source

### Prerequisites

- Rust toolchain with `aarch64-linux-android` target
- Clang with BPF backend (`clang -target bpf`)
- Android SDK and Android NDK
- JDK 17+ and Gradle 9+
- Python 3

### Commands

```bash
# Run Rust unit tests
cargo test --workspace

# Run Kotlin host unit tests
(cd host && gradle :app:test --no-daemon)

# Build Release module ZIP
./scripts/build.sh --release

# Build Debug module ZIP
./scripts/build.sh --debug
```

## License

Licensed under the [MIT License](LICENSE), except for the eBPF kernel probe (`crates/ksuprompt-ebpf/bpf/observe.bpf.c`), which is dual-licensed under `GPL-2.0-only OR MIT`.
