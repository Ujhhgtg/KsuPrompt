//! High-level eBPF observer for unauthorized `/system/bin/su` attempts.

pub mod elf;
pub mod ringbuf;
pub mod sys;

use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use crate::elf::{parse_bpf_elf, patch_map_relocations};
use crate::ringbuf::RingBuffer;
use crate::sys::{
    KprobeAttachment, attach_kprobe, bpf_map_create, bpf_prog_load_kprobe, raise_memlock_rlimit,
};

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuAttemptEvent {
    pub uid: u32,
    pub pid: u32,
    pub tid: u32,
    pub syscall_kind: u32,
    pub ktime_ns: u64,
    pub comm: [u8; 16],
}

impl SuAttemptEvent {
    pub fn comm_str(&self) -> &str {
        let end = self
            .comm
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.comm.len());
        std::str::from_utf8(&self.comm[..end]).unwrap_or("")
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < std::mem::size_of::<Self>() {
            return None;
        }
        // SAFETY: SuAttemptEvent is repr(C) POD.
        Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const Self) })
    }
}

pub struct EbpfObserver {
    _map_fds: Vec<OwnedFd>,
    _prog_fds: Vec<OwnedFd>,
    _attachments: Vec<KprobeAttachment>,
    ringbuf: RingBuffer,
}

impl EbpfObserver {
    pub fn load_from_bytes(elf_bytes: &[u8]) -> Result<Self> {
        raise_memlock_rlimit();

        let parsed = parse_bpf_elf(elf_bytes).context("parse observe.bpf.o")?;
        if parsed.programs.is_empty() {
            bail!("no kprobe/* programs found in eBPF object");
        }

        let mut owned_maps = Vec::new();
        let mut map_fd_by_name: HashMap<String, RawFd> = HashMap::new();
        let mut events_ring_size: Option<(RawFd, usize)> = None;

        for m in &parsed.maps {
            let fd = bpf_map_create(
                &m.name,
                m.map_type,
                m.key_size,
                m.value_size,
                m.max_entries,
                m.map_flags,
            )?;
            let raw = fd.as_raw_fd();
            if m.name == "events" {
                events_ring_size = Some((raw, m.max_entries as usize));
            }
            map_fd_by_name.insert(m.name.clone(), raw);
            owned_maps.push(fd);
        }

        let (events_fd, ring_size) = events_ring_size
            .ok_or_else(|| anyhow::anyhow!("eBPF object missing `events` ringbuf map"))?;

        let mut owned_progs = Vec::new();
        let mut attachments = Vec::new();

        for prog in &parsed.programs {
            let patched = patch_map_relocations(prog, &parsed.maps, &map_fd_by_name)?;
            let prog_fd = bpf_prog_load_kprobe(&prog.attach_symbol, &patched, &parsed.license)?;
            let att = attach_kprobe(prog_fd.as_raw_fd(), &prog.attach_symbol)
                .with_context(|| format!("attach kprobe {}", prog.attach_symbol))?;
            log::info!("Attached eBPF kprobe: {}", prog.attach_symbol);
            owned_progs.push(prog_fd);
            attachments.push(att);
        }

        let ringbuf = RingBuffer::new(events_fd, ring_size)?;

        Ok(Self {
            _map_fds: owned_maps,
            _prog_fds: owned_progs,
            _attachments: attachments,
            ringbuf,
        })
    }

    pub fn ringbuf_fd(&self) -> RawFd {
        self.ringbuf.raw_fd()
    }

    pub fn drain_events<F>(&mut self, mut on_event: F) -> usize
    where
        F: FnMut(SuAttemptEvent),
    {
        self.ringbuf.consume(|raw| {
            if let Some(ev) = SuAttemptEvent::from_bytes(raw) {
                on_event(ev);
            }
        })
    }

    pub fn poll_events<F>(&mut self, timeout_ms: i32, mut on_event: F) -> std::io::Result<usize>
    where
        F: FnMut(SuAttemptEvent),
    {
        self.ringbuf.poll(timeout_ms, |raw| {
            if let Some(ev) = SuAttemptEvent::from_bytes(raw) {
                on_event(ev);
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn event_struct_layout() {
        assert_eq!(std::mem::size_of::<SuAttemptEvent>(), 40);
    }

    #[test]
    fn compile_and_parse_observe_bpf_object() {
        let src = concat!(env!("CARGO_MANIFEST_DIR"), "/bpf/observe.bpf.c");
        let out =
            std::env::temp_dir().join(format!("ksuprompt_test_observe_{}.o", std::process::id()));
        let status = Command::new("clang")
            .args(["-target", "bpf", "-O2", "-Wall", "-Werror", "-c", src, "-o"])
            .arg(&out)
            .status()
            .expect("clang must be available for BPF compilation");
        assert!(status.success(), "clang failed to compile observe.bpf.c");

        let bytes = std::fs::read(&out).unwrap();
        let _ = std::fs::remove_file(&out);

        let parsed = parse_bpf_elf(&bytes).expect("parse_bpf_elf failed");
        assert_eq!(parsed.license, "Dual MIT/GPL");
        assert_eq!(parsed.maps.len(), 2);
        assert!(
            parsed
                .maps
                .iter()
                .any(|m| m.name == "events" && m.map_type == 27)
        );
        assert!(
            parsed
                .maps
                .iter()
                .any(|m| m.name == "rate_limit" && m.map_type == 9)
        );

        assert_eq!(parsed.programs.len(), 2);
        let syms: Vec<&str> = parsed
            .programs
            .iter()
            .map(|p| p.attach_symbol.as_str())
            .collect();
        assert!(syms.contains(&"__arm64_sys_execve"));
        assert!(syms.contains(&"__arm64_sys_execveat"));

        let mut fake_fds = HashMap::new();
        fake_fds.insert("events".to_string(), 11);
        fake_fds.insert("rate_limit".to_string(), 12);
        for prog in &parsed.programs {
            assert!(
                !prog.relocs.is_empty(),
                "expected map relocations in {}",
                prog.section
            );
            let patched = patch_map_relocations(prog, &parsed.maps, &fake_fds).unwrap();
            assert_eq!(patched.len(), prog.insns.len());
        }
    }
}
