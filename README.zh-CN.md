# KsuPrompt

[![CI](https://github.com/Ujhhgtg/KsuPrompt/actions/workflows/ci.yml/badge.svg)](https://github.com/Ujhhgtg/KsuPrompt/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Ujhhgtg/KsuPrompt)](https://github.com/Ujhhgtg/KsuPrompt/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) | 简体中文

面向 ARM64 Android 设备的 **KernelSU** 及兼容分支的异步 `su` 授权通知模块。

当未授权应用尝试执行 `/system/bin/su` 时，**KsuPrompt** 通过轻量级 eBPF kprobe 观测到该行为并弹出通知。你可以选择 **仅授权**、**授权并重启** 或 **忽略**，并在 KernelSU 管理器中随时查看或撤销授权。

## 特性

- **零目标应用注入、无附属 APK**：仅以单个 KernelSU/Zygisk 模块 ZIP 分发，不安装额外应用。
- **通用 eBPF 观测器**：使用零依赖 ELF/BPF 加载器挂载 `__arm64_sys_execve` 与 `__arm64_sys_execveat`。支持原厂 ARM64 GKI 5.10–6.12+ 内核，无需 `CONFIG_FTRACE_SYSCALLS`、BTF/CO-RE 或按 KMI 单独编译。
- **可选的类 Magisk 授权成功 Toast**：仅在启用时动态挂载 `commit_creds` 的 `kprobe`/`kretprobe`，当已授权应用切换到 UID 0 时弹出 Toast（`<应用名> 已被授予超级用户权限`），并支持按 UID 去重。
- **原生 KernelSU 配置兼容**：通过短生命周期子进程切换到 KernelSU 管理器 UID，按管理器的 `pickPrimary()` 共享 UID 键规则写入兼容的 `app_profile` v4 默认 root 配置并回读校验；在管理器中手动授权后也会自动消除待处理通知。
- **多用户、工作资料与共享 UID 感知**：完整处理多用户 UID，将提示绑定到确切的安装身份，并持久化在应用覆盖更新后仍生效的忽略列表。
- **防止 ColorOS 搞坏通知横幅**：修复 ColorOS 设备上即使通知渠道为 `HIGH` 重要性也不弹出横幅通知的问题。
- **安全支持 `late-load` 与反复软重启**：完整支持 KernelSU `late-load` 与软重启流程。

## 架构

```text
[未授权应用 execve("/system/bin/su")]  ──► KernelSU 返回 ENOENT（行为不变）
[可选：已授权应用 commit_creds → 0]     ──► 弹出类 Magisk 授权 Toast（启用时）
                      │
                      ▼ (只读 kprobe/kretprobe + ringbuf)
             ksupromptd (Rust, root)
        ┌─────────────┼─────────────┐
        │             │             │
        ▼             ▼             ▼
    策略事件或      抽象命名空间     ksuprompt-authorize
    UID 轮询        Unix IPC      (fork 管理器 UID 子进程，
   （外部同步）    + 32B 令牌      GET/SET_APP_PROFILE + 回读校验，
                      │            am force-stop / am start)
                      ▼
             ksuprompt-host (app_process, euid 1000)
                      │
                      ▼ ("activity" Binder 桥接 _KSP / _KSL)
             ksuprompt-zygisk (system_server 内 Zygisk)
```

## 环境要求

- **架构**：`arm64-v8a`（`aarch64`）
- **内核**：Android GKI 5.10+（或启用了 `CONFIG_BPF_SYSCALL=y`、`CONFIG_KPROBES=y`、`CONFIG_KPROBE_EVENTS=y`、`CONFIG_BPF_EVENTS=y` 的自定义 Linux 5.10+ 内核）
- **Android 版本**：Android 11+（API 30+）
- **Root 方案**：KernelSU v3.3.0+，或支持 UAPI 2+、兼容 v4 应用配置且使用标准 `/system/bin/su` 路径的兼容分支
- **Zygisk**：任意 Zygisk 实现（如 ZygiskNext、ReZygisk、NeoZygisk、YukiZygisk）

### KernelSU 分支兼容性

KsuPrompt 会在启动时探测驱动的实际能力。以下示例基于上游源码与 ABI 核对，具体设备支持情况还取决于上述内核与 Zygisk 要求。

| 策略同步方式 | 示例版本 |
| --- | --- |
| 原生快照与事件 | KernelSU v3.3.2、BakaSU v1.0.0、FinaSU v2.2.0 |
| 待处理 UID 轮询 | KernelSU v3.3.0–3.3.1、KernelSU-Next v3.4.2、SukiSU Nova v3.0.0、YukiSU v1.9.0、KazeSU v1.0.2、MKSU v9.9.9、SakiSU v4.3.0-sakisu.1 |

当上述任一原生能力不可用时，守护进程会仅对存在待处理通知的 UID 约每秒检查一次，空闲时跳过查询。可在 `/data/adb/ksuprompt/supervisor.log` 中查看当前生效的模式。

### 越狱模式与软重启说明

- 在 KernelSU 通过越狱模式 `late-load` 期间，`ksupromptd` 与 `ksuprompt-host` 会立即启动。如果你的 Zygisk 实现支持对 `system_server` 实时热注入（如 NeoZygisk），无需重启即可立即收到通知。
- 如果你的 Zygisk 实现会推迟到软重启时才激活（如 YukiZygisk），在 `late-load` 后执行一次 KernelSU 软重启即可；之后的每次软重启都会干净地关闭并重新初始化两个守护进程。

## 安装

1. 从 [Releases](https://github.com/Ujhhgtg/KsuPrompt/releases) 下载 `ksuprompt-<version>-release-arm64.zip`（可选通过对应的 `.sha256` 文件校验完整性）。
2. 在 **KernelSU 管理器** → **模块** 中刷入该 ZIP。
3. 重启（或软重启）设备。

## 模块设置

在 KernelSU 管理器中点击 KsuPrompt 的 **操作（Action）** 按钮，然后展开设置通知。点击 **启用** 或 **禁用** 切换当前选中项，点击 **下一项** 循环切换，点击 **保存** 应用更改；划掉通知即可放弃未保存的修改。

| 设置项 | 默认值 | 说明 |
| --- | --- | --- |
| su 授权优先使用实时通知 | 开启 | 在系统允许时，为新的授权请求优先使用 Android 16+ 实时通知（Live Updates）。 |
| su 授权成功时弹出 Toast 提示 | 关闭 | 当已授权应用切换到 root 时弹出 Toast 提示。 |
| Toast 提示去重 | 关闭 | 每个完整 UID 每 3 秒最多显示一次 Toast。 |

KsuPrompt 将 `settings.json` 与 `ignored.json` 保存在 `/data/adb/ksuprompt/` 下。模块升级时会保留这两个文件，卸载模块时会自动清除。

## 从源码构建

### 前置依赖

- Rust 工具链及 `aarch64-linux-android` target
- 带 BPF 后端的 Clang
- Android SDK Platform 36 或更高版本与 Android NDK
- JDK 17+ 与 Gradle 9+
- Python 3

### 构建命令

```bash
# 运行 Rust 单元测试
cargo test --workspace

# 运行 Kotlin host 单元测试
(cd host && gradle :app:test --no-daemon)

# 构建 Release 模块 ZIP
./scripts/build.sh --release

# 构建 Debug 模块 ZIP
./scripts/build.sh --debug
```

## 许可证

除 eBPF 内核探针（`crates/ksuprompt-ebpf/bpf/observe.bpf.c`）采用 `GPL-2.0-only OR MIT` 双许可外，其余代码均基于 [MIT License](LICENSE) 开源。
