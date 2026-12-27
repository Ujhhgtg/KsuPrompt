# KsuPrompt

[![CI](https://github.com/Ujhhgtg/KsuPrompt/actions/workflows/ci.yml/badge.svg)](https://github.com/Ujhhgtg/KsuPrompt/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Ujhhgtg/KsuPrompt)](https://github.com/Ujhhgtg/KsuPrompt/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Asynchronous `su` authorization notifications for **KernelSU** and compatible forks on ARM64 Android devices.

When an unauthorized app attempts to execute `/system/bin/su`, **KsuPrompt** observes the attempt via a lightweight eBPF kprobe and posts a high-priority notification. Choose **Allow**, **Allow & Restart**, or **Ignore**. You can review and revoke grants in your KernelSU manager.

## Features

- **Zero target-app injection & zero companion APK**: Ships as a single KernelSU/Zygisk module ZIP with no extra installed app.
- **Universal eBPF observer**: Uses an eBPF object attached to `__arm64_sys_execve` and `__arm64_sys_execveat` with a zero-dependency ELF/BPF loader. Works on stock ARM64 GKI 5.10–6.12+ kernels without `CONFIG_FTRACE_SYSCALLS`, BTF/CO-RE, or per-KMI builds.
- **Optional Magisk-style root grant Toasts**: Dynamically attaches `kprobe`/`kretprobe` on `commit_creds` only when enabled, displaying a Toast (`<App> was granted superuser rights`) when an authorized app transitions to UID 0, with optional per-UID deduplication.
- **Native KernelSU profile compatibility**: Grants root through a short-lived child process that switches to the KernelSU Manager UID, writes a Manager-compatible `app_profile` v4 default root profile using Manager's `pickPrimary()` shared-UID key rules, verifies readback, and dismisses pending prompts when you grant access in the manager.
- **Multi-user, Work Profile & Shared UID aware**: Handles full UIDs, binds prompts to exact installation identity, and persists upgrade-preserving ignore entries.
- **Prevents ColorOS from fucking up our notifications**: Fixes notification banner not showing up despite `HIGH` notification importance on ColorOS devices.
- **Late-load & repeated soft-reboot safe**: Supports KernelSU `late-load` and soft reboots.

## Architecture

```text
[Unauthorized app execve("/system/bin/su")]  ──► KernelSU returns ENOENT (unchanged)
[Optional: authorized app commit_creds → 0]  ──► Magisk-style grant Toast (when enabled)
                      │
                      ▼ (read-only kprobe/kretprobe + ringbuf)
             ksupromptd (Rust, root)
        ┌─────────────┼─────────────┐
        │             │             │
        ▼             ▼             ▼
  Policy events   Abstract      ksuprompt-authorize
  or UID polling  Unix IPC      (forks Manager-UID child,
  (external sync)  + 32B token   GET/SET_APP_PROFILE + readback,
                      │          am force-stop / am start)
                      ▼
             ksuprompt-host (app_process, euid 1000)
                      │
                      ▼ ("activity" Binder bridge _KSP / _KSL)
             ksuprompt-zygisk (Zygisk in system_server)
```

## Requirements

- **Architecture**: `arm64-v8a` (`aarch64`)
- **Kernel**: Android GKI 5.10+ (or custom Linux 5.10+ kernel with `CONFIG_BPF_SYSCALL=y`, `CONFIG_KPROBES=y`, `CONFIG_KPROBE_EVENTS=y`, `CONFIG_BPF_EVENTS=y`)
- **Android**: Android 11+ (API 30+)
- **Root**: KernelSU v3.3.0+ or a fork with UAPI 2+, compatible v4 app profiles, and the standard `/system/bin/su` path
- **Zygisk**: Any Zygisk implementation (e.g., ZygiskNext, ReZygisk, NeoZygisk, YukiZygisk)

### KernelSU forks

KsuPrompt checks the driver's actual capabilities at startup. The following examples are based on upstream source and ABI checks. Device support also depends on the kernel and Zygisk requirements above.

| Policy sync | Example builds |
| --- | --- |
| Native snapshots and events | KernelSU v3.3.2, BakaSU v1.0.0, FinaSU v2.2.0 |
| Pending UID checks | KernelSU v3.3.0–3.3.1, KernelSU-Next v3.4.2, SukiSU Nova v3.0.0, YukiSU v1.9.0, KazeSU v1.0.2, MKSU v9.9.9, SakiSU v4.3.0-sakisu.1 |

When either capability is unavailable, the supervisor checks only UIDs with pending notifications about once a second. It skips these queries while idle. Check `/data/adb/ksuprompt/supervisor.log` for the active mode.

### Late-Load & Soft Reboot Notes

- During KernelSU `late-load`, `ksupromptd` and `ksuprompt-host` start immediately. If your Zygisk implementation supports live `system_server` late-injection (e.g., NeoZygisk), notifications work right away without rebooting.
- If your Zygisk implementation defers activation until a soft reboot (e.g., YukiZygisk), perform one KernelSU soft reboot after `late-load`; all subsequent soft reboots cleanly tear down and reinitialize both daemons.

## Installation

1. Download `ksuprompt-<version>-release-arm64.zip` (and optionally verify against its `.sha256` file) from [Releases](https://github.com/Ujhhgtg/KsuPrompt/releases).
2. Flash the ZIP in **KernelSU Manager** → **Modules**.
3. Reboot (or soft-reboot) your device.

## Module settings

Tap **Action** on KsuPrompt in KernelSU Manager and expand the settings notification. **Enable** or **Disable** toggles the selected item, **Next** cycles through the list, and **Save** applies the changes. Swipe the notification away to discard edits.

| Setting | Default | Behavior |
| --- | --- | --- |
| Prefer Live Updates for su | On | Requests Android 16+ Live Updates for new authorization prompts when permitted. |
| Show Toast on su success | Off | Shows a Toast when an authorized app switches to root. |
| Suppress duplicate Toasts | Off | Shows at most one Toast per full UID every three seconds. |

KsuPrompt stores `settings.json` and `ignored.json` under `/data/adb/ksuprompt/`. Upgrades preserve both files. Uninstalling the module removes them.

## Building from Source

### Prerequisites

- Rust toolchain with `aarch64-linux-android` target
- Clang with BPF backend (`clang -target bpf`)
- Android SDK Platform 36 or newer and Android NDK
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
