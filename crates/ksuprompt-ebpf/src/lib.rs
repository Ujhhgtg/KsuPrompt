//! High-level eBPF observer for su attempts and app-to-root transitions.

pub mod elf;
pub mod ringbuf;
pub mod sys;

use anyhow::{Context, Result};
use std::collections::HashMap;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use crate::elf::{ParsedBpfObject, parse_bpf_elf, patch_map_relocations};
use crate::ringbuf::RingBuffer;
use crate::sys::{
    KprobeAttachment, attach_kprobe, bpf_map_create, bpf_prog_load_kprobe, raise_memlock_rlimit,
};

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuEvent {
    pub uid: u32,
    pub pid: u32,
    pub tid: u32,
    pub kind: u32,
    pub ktime_ns: u64,
    pub comm: [u8; 16],
}

impl SuEvent {
    pub const ROOT_TRANSITION: u32 = 2;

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
        // SAFETY: SuEvent is repr(C) POD.
        Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const Self) })
    }
}

pub struct EbpfObserver {
    parsed: ParsedBpfObject,
    _events: OwnedFd,
    _exec_probes: Vec<KprobeAttachment>,
    root_probes: Vec<KprobeAttachment>,
    ringbuf: RingBuffer,
}

fn create_map(parsed: &ParsedBpfObject, name: &str) -> Result<(OwnedFd, usize)> {
    let m = parsed
        .maps
        .iter()
        .find(|m| m.name == name)
        .with_context(|| format!("missing BPF map {name}"))?;
    let fd = bpf_map_create(
        name,
        m.map_type,
        m.key_size,
        m.value_size,
        m.max_entries,
        m.map_flags,
    )?;
    Ok((fd, m.max_entries as usize))
}

// Perf holds references to the attached programs, which in turn retain their maps.
// Dropping a partially attached group also detaches its first probe.
fn attach_group(
    parsed: &ParsedBpfObject,
    events: RawFd,
    map_name: &str,
    sections: [&str; 2],
) -> Result<Vec<KprobeAttachment>> {
    let (state, _) = create_map(parsed, map_name)?;
    let fds = HashMap::from([
        ("events".to_owned(), events),
        (map_name.to_owned(), state.as_raw_fd()),
    ]);
    let mut attachments = Vec::new();
    for section in sections {
        let prog = parsed
            .programs
            .iter()
            .find(|p| p.section == section)
            .with_context(|| format!("missing BPF section {section}"))?;
        let patched = patch_map_relocations(prog, &parsed.maps, &fds)?;
        let fd = bpf_prog_load_kprobe(&prog.attach_symbol, &patched, &parsed.license)?;
        let retprobe = prog.section.starts_with("kretprobe/");
        let att = attach_kprobe(fd.as_raw_fd(), &prog.attach_symbol, retprobe)
            .with_context(|| format!("attach {}", prog.section))?;
        log::info!("Attached eBPF probe: {}", prog.section);
        attachments.push(att);
    }
    Ok(attachments)
}

impl EbpfObserver {
    pub fn load_from_bytes(elf_bytes: &[u8]) -> Result<Self> {
        raise_memlock_rlimit();
        let parsed = parse_bpf_elf(elf_bytes).context("parse observe.bpf.o")?;
        let (events, ring_size) = create_map(&parsed, "events")?;
        let ringbuf = RingBuffer::new(events.as_raw_fd(), ring_size)?;
        let exec_probes = attach_group(
            &parsed,
            events.as_raw_fd(),
            "rate_limit",
            ["kprobe/__arm64_sys_execve", "kprobe/__arm64_sys_execveat"],
        )?;
        Ok(Self {
            parsed,
            _events: events,
            _exec_probes: exec_probes,
            root_probes: Vec::new(),
            ringbuf,
        })
    }

    pub fn set_root_observation(&mut self, enabled: bool) -> Result<()> {
        if !enabled {
            self.root_probes.clear();
        } else if self.root_probes.is_empty() {
            self.root_probes = attach_group(
                &self.parsed,
                self.ringbuf_fd(),
                "old_uids",
                ["kprobe/commit_creds", "kretprobe/commit_creds"],
            )?;
        }
        Ok(())
    }

    pub fn ringbuf_fd(&self) -> RawFd {
        self.ringbuf.raw_fd()
    }

    pub fn drain_events<F>(&mut self, mut on_event: F) -> usize
    where
        F: FnMut(SuEvent),
    {
        self.ringbuf.consume(|raw| {
            if let Some(ev) = SuEvent::from_bytes(raw) {
                on_event(ev);
            }
        })
    }

    pub fn poll_events<F>(&mut self, timeout_ms: i32, mut on_event: F) -> std::io::Result<usize>
    where
        F: FnMut(SuEvent),
    {
        self.ringbuf.poll(timeout_ms, |raw| {
            if let Some(ev) = SuEvent::from_bytes(raw) {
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
        assert_eq!(std::mem::size_of::<SuEvent>(), 40);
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
        assert_eq!(parsed.maps.len(), 3);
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

        assert_eq!(parsed.programs.len(), 4);
        for section in ["kprobe/commit_creds", "kretprobe/commit_creds"] {
            assert!(
                parsed
                    .programs
                    .iter()
                    .any(|p| p.section == section && p.attach_symbol == "commit_creds")
            );
        }
        let syms: Vec<&str> = parsed
            .programs
            .iter()
            .map(|p| p.attach_symbol.as_str())
            .collect();
        assert!(syms.contains(&"__arm64_sys_execve"));
        assert!(syms.contains(&"__arm64_sys_execveat"));

        let mut fake_fds = HashMap::new();
        fake_fds.insert("old_uids".to_string(), 13);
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
