//! Raw Linux `bpf(2)` and `perf_event_open(2)` syscall wrappers for kprobe eBPF attachment.

use anyhow::{Context, Result, bail};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

const BPF_MAP_CREATE: libc::c_int = 0;
const BPF_PROG_LOAD: libc::c_int = 5;
const BPF_PROG_TYPE_KPROBE: u32 = 2;

const PERF_TYPE_TRACEPOINT: u32 = 2;
const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 1 << 3;

// ioctl numbers for perf events (identical on arm64 and x86_64):
// PERF_EVENT_IOC_ENABLE  = _IO('$', 0)  = 0x2400
// PERF_EVENT_IOC_SET_BPF = _IOW('$', 8, u32) = 0x40042408
const PERF_EVENT_IOC_ENABLE: libc::c_ulong = 0x2400;
const PERF_EVENT_IOC_SET_BPF: libc::c_ulong = 0x4004_2408;

#[repr(C)]
struct BpfMapCreateAttr {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; 16],
}

#[repr(C)]
struct BpfProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
}

#[repr(C)]
struct PerfEventAttr {
    type_: u32,
    size: u32,
    config: u64,
    sample_period_or_freq: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup_events_or_watermark: u32,
    bp_type: u32,
    config1: u64,
    config2: u64,
    branch_sample_type: u64,
    sample_regs_user: u64,
    sample_stack_user: u32,
    clockid: i32,
    sample_regs_intr: u64,
    aux_watermark: u32,
    sample_max_stack: u16,
    reserved_2: u16,
    aux_sample_size: u32,
    reserved_3: u32,
    sig_data: u64,
}

pub fn raise_memlock_rlimit() {
    let lim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    unsafe {
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &lim);
    }
}

fn copy_name16(name: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let bytes = name.as_bytes();
    let n = bytes.len().min(15);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

pub fn bpf_map_create(
    name: &str,
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
) -> Result<OwnedFd> {
    let attr = BpfMapCreateAttr {
        map_type,
        key_size,
        value_size,
        max_entries,
        map_flags,
        inner_map_fd: 0,
        numa_node: 0,
        map_name: copy_name16(name),
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_CREATE,
            &attr as *const BpfMapCreateAttr,
            std::mem::size_of::<BpfMapCreateAttr>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("bpf(BPF_MAP_CREATE) failed for map {name}"));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

pub fn bpf_prog_load_kprobe(name: &str, insns: &[u8], license: &str) -> Result<OwnedFd> {
    if insns.len() % 8 != 0 || insns.is_empty() {
        bail!("invalid BPF instruction stream length: {}", insns.len());
    }
    let c_license = CString::new(license).context("invalid license string")?;
    let mut log_buf = vec![0u8; 64 * 1024];

    // First attempt without verifier log (faster, avoids ENOSPC if log is verbose).
    let mut attr = BpfProgLoadAttr {
        prog_type: BPF_PROG_TYPE_KPROBE,
        insn_cnt: (insns.len() / 8) as u32,
        insns: insns.as_ptr() as u64,
        license: c_license.as_ptr() as u64,
        log_level: 0,
        log_size: 0,
        log_buf: 0,
        kern_version: 0,
        prog_flags: 0,
        prog_name: copy_name16(name),
        prog_ifindex: 0,
        expected_attach_type: 0,
    };

    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_LOAD,
            &attr as *const BpfProgLoadAttr,
            std::mem::size_of::<BpfProgLoadAttr>(),
        )
    };
    if fd >= 0 {
        return Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) });
    }

    // Retry with verifier log enabled to capture exact diagnostic.
    attr.log_level = 1;
    attr.log_size = log_buf.len() as u32;
    attr.log_buf = log_buf.as_mut_ptr() as u64;
    let fd2 = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_LOAD,
            &attr as *const BpfProgLoadAttr,
            std::mem::size_of::<BpfProgLoadAttr>(),
        )
    };
    if fd2 >= 0 {
        return Ok(unsafe { OwnedFd::from_raw_fd(fd2 as RawFd) });
    }

    let err = io::Error::last_os_error();
    let end = log_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(log_buf.len());
    let vlog = String::from_utf8_lossy(&log_buf[..end]);
    bail!("bpf(BPF_PROG_LOAD) failed for {name}: {err}\nverifier log:\n{vlog}");
}

/// Active kprobe attachment; dropping it closes the perf fd (detaching the kprobe)
/// and removes any legacy tracefs kprobe_event if the fallback path was used.
pub struct KprobeAttachment {
    _perf_fd: OwnedFd,
    // Drop the perf fd before removing the tracefs event.
    _legacy_event: Option<TraceEvent>,
}

struct TraceEvent(String);

impl Drop for TraceEvent {
    fn drop(&mut self) {
        let ev = &self.0;
        for base in ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"] {
            let p = format!("{base}/kprobe_events");
            if fs::OpenOptions::new()
                .append(true)
                .open(&p)
                .and_then(|mut f| std::io::Write::write_all(&mut f, format!("-:{ev}\n").as_bytes()))
                .is_ok()
            {
                break;
            }
        }
    }
}

pub fn attach_kprobe(prog_fd: RawFd, symbol: &str, retprobe: bool) -> Result<KprobeAttachment> {
    if let Ok(att) = attach_kprobe_pmu(prog_fd, symbol, retprobe) {
        return Ok(att);
    }
    attach_kprobe_tracefs(prog_fd, symbol, retprobe)
}

fn attach_kprobe_pmu(prog_fd: RawFd, symbol: &str, retprobe: bool) -> Result<KprobeAttachment> {
    let type_str = fs::read_to_string("/sys/bus/event_source/devices/kprobe/type")
        .context("read kprobe PMU type")?;
    let pmu_type: u32 = type_str.trim().parse().context("parse kprobe PMU type")?;
    let c_sym = CString::new(symbol).context("invalid kprobe symbol")?;

    let mut attr: PerfEventAttr = unsafe { std::mem::zeroed() };
    attr.type_ = pmu_type;
    attr.size = std::mem::size_of::<PerfEventAttr>() as u32;
    attr.config = u64::from(retprobe); // PERF_PROBE_CONFIG_IS_RETPROBE (bit 0)
    attr.config1 = c_sym.as_ptr() as u64;
    attr.config2 = 0; // offset 0

    let perf_fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            &attr as *const PerfEventAttr,
            -1 as libc::pid_t,
            0 as libc::c_int,
            -1 as libc::c_int,
            PERF_FLAG_FD_CLOEXEC,
        )
    };
    if perf_fd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("perf_event_open(kprobe PMU) failed for {symbol}"));
    }
    let perf_fd = unsafe { OwnedFd::from_raw_fd(perf_fd as RawFd) };
    attach_bpf_to_perf(perf_fd.as_raw_fd(), prog_fd)?;
    Ok(KprobeAttachment {
        _perf_fd: perf_fd,
        _legacy_event: None,
    })
}

fn attach_kprobe_tracefs(prog_fd: RawFd, symbol: &str, retprobe: bool) -> Result<KprobeAttachment> {
    let tracefs = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .into_iter()
        .find(|p| fs::metadata(format!("{p}/kprobe_events")).is_ok())
        .ok_or_else(|| anyhow::anyhow!("neither kprobe PMU nor tracefs kprobe_events available"))?;

    let kind = if retprobe { 'r' } else { 'p' };
    let ev_name = format!(
        "ksuprompt_{}_{kind}_{}",
        std::process::id(),
        symbol.trim_start_matches('_')
    );
    let spec = format!("{kind}:kprobes/{ev_name} {symbol}\n");
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(format!("{tracefs}/kprobe_events"))
            .context("open kprobe_events")?;
        std::io::Write::write_all(&mut f, spec.as_bytes()).context("register kprobe_event")?;
    }

    let event = TraceEvent(format!("kprobes/{ev_name}"));
    let id_path = format!("{tracefs}/events/kprobes/{ev_name}/id");
    let id: u64 = fs::read_to_string(&id_path)
        .with_context(|| format!("read {id_path}"))?
        .trim()
        .parse()
        .context("parse kprobe tracepoint id")?;

    let mut attr: PerfEventAttr = unsafe { std::mem::zeroed() };
    attr.type_ = PERF_TYPE_TRACEPOINT;
    attr.size = std::mem::size_of::<PerfEventAttr>() as u32;
    attr.config = id;

    let perf_fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            &attr as *const PerfEventAttr,
            -1 as libc::pid_t,
            0 as libc::c_int,
            -1 as libc::c_int,
            PERF_FLAG_FD_CLOEXEC,
        )
    };
    if perf_fd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("perf_event_open(tracefs kprobe) failed for {symbol}"));
    }
    let perf_fd = unsafe { OwnedFd::from_raw_fd(perf_fd as RawFd) };
    attach_bpf_to_perf(perf_fd.as_raw_fd(), prog_fd)?;
    Ok(KprobeAttachment {
        _perf_fd: perf_fd,
        _legacy_event: Some(event),
    })
}

fn attach_bpf_to_perf(perf_fd: RawFd, prog_fd: RawFd) -> Result<()> {
    let r1 = unsafe { libc::ioctl(perf_fd, PERF_EVENT_IOC_SET_BPF as _, prog_fd) };
    if r1 < 0 {
        return Err(io::Error::last_os_error()).context("PERF_EVENT_IOC_SET_BPF");
    }
    let r2 = unsafe { libc::ioctl(perf_fd, PERF_EVENT_IOC_ENABLE as _, 0) };
    if r2 < 0 {
        return Err(io::Error::last_os_error()).context("PERF_EVENT_IOC_ENABLE");
    }
    Ok(())
}
