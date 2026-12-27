//! Framed JSON IPC protocol between `ksupromptd` (Rust root supervisor) and
//! `ksuprompt-host` (Kotlin `app_process` notification & package host).
//!
//! Wire format: 4-byte big-endian unsigned length prefix (`<= MAX_FRAME_LEN`) followed by UTF-8 JSON.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

pub const MAX_FRAME_LEN: usize = 256 * 1024;
pub const IPC_ABSTRACT_SOCKET_NAME: &str = "ksuprompt_ipc_v1";
pub const PROTOCOL_VERSION: u32 = 3;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Settings {
    pub prefer_live: bool,
    pub root_toast: bool,
    pub dedup_toast: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            prefer_live: true,
            root_toast: false,
            dedup_toast: false,
        }
    }
}

/// Semantic status kind rendered in the user's current system locale by `ksuprompt-host`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PromptStatusKind {
    Granted,
    GrantedAndRestarted,
    GrantedRestartFailed { reason: String },
    IdentityChanged,
    VerifyTimeout,
    GrantReadbackFailed,
    GrantWriteFailed,
    GrantSpawnFailed { error: String },
}

/// Messages sent from `ksupromptd` (supervisor) to `ksuprompt-host` (Kotlin app_process).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SupervisorToHost {
    AuthOk {
        protocol_version: u32,
    },
    QueryUid {
        req_id: u64,
        uid: u32,
    },
    ShowSettings {
        settings: Settings,
    },
    SettingsSaved {
        success: bool,
    },
    ShowRootToast {
        uid: u32,
    },
    PostPrompt {
        prefer_live: bool,
        prompt_id: u64,
        uid: u32,
        user_id: u32,
        user_name: Option<String>,
        primary_label: String,
        primary_package: String,
        package_names: Vec<String>,
        allow_only_action: String,
        allow_restart_action: String,
        ignore_action: String,
        delete_action: String,
    },
    UpdatePromptStatus {
        prompt_id: u64,
        user_id: u32,
        display_name: String,
        shared_pkg_count: usize,
        status: PromptStatusKind,
        auto_cancel_ms: u64,
    },
    CancelPrompt {
        prompt_id: u64,
        user_id: u32,
    },
    CancelAllPrompts,
    Shutdown,
}

/// Package metadata collected via `IPackageManager` by `ksuprompt-host`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageEntry {
    pub package_name: String,
    pub label: String,
    pub shared_user_id: Option<String>,
    pub shared_user_label: i32,
    pub first_install_time: i64,
    pub version_code: i64,
    /// Lowercase hex SHA-256 of sorted APK signing certificates joined with `,`.
    pub signing_digest: String,
    /// Resolved launcher component (`pkg/cls`) for `user_id`, if any.
    pub launch_component: Option<String>,
}

/// Messages sent from `ksuprompt-host` to `ksupromptd`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostToSupervisor {
    Hello {
        token: String,
        protocol_version: u32,
        system_context_ready: bool,
    },
    SystemContextReady {
        ready: bool,
    },
    UidInfo {
        req_id: u64,
        uid: u32,
        user_id: u32,
        user_name: Option<String>,
        primary_package: Option<String>,
        packages: Vec<PackageEntry>,
    },
    ActionClicked {
        action_token: String,
    },
    SaveSettings {
        settings: Settings,
    },
    PromptDismissed {
        action_token: String,
    },
}

pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<()> {
    let payload = serde_json::to_vec(msg).context("serialize IPC frame")?;
    if payload.len() > MAX_FRAME_LEN {
        bail!("IPC frame too large: {} > {}", payload.len(), MAX_FRAME_LEN);
    }
    let len = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len).context("write IPC frame length")?;
    writer.write_all(&payload).context("write IPC frame body")?;
    writer.flush().context("flush IPC frame")?;
    Ok(())
}

pub fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(reader: &mut R) -> Result<Option<T>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e).context("read IPC frame length"),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_LEN {
        bail!("invalid IPC frame length: {len}");
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .context("read IPC frame body")?;
    let msg = serde_json::from_slice(&payload).context("deserialize IPC frame")?;
    Ok(Some(msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn roundtrip_supervisor_and_host_messages() {
        let mut buf = Vec::new();
        let msg = SupervisorToHost::PostPrompt {
            prefer_live: true,
            prompt_id: 42,
            uid: 1010123,
            user_id: 10,
            user_name: Some("Work".into()),
            primary_label: "Example".into(),
            primary_package: "com.example.app".into(),
            package_names: vec!["com.example.app".into()],
            allow_only_action: "act_allow".into(),
            allow_restart_action: "act_restart".into(),
            ignore_action: "act_ignore".into(),
            delete_action: "act_del".into(),
        };
        write_frame(&mut buf, &msg).unwrap();
        let status = SupervisorToHost::UpdatePromptStatus {
            prompt_id: 42,
            user_id: 10,
            display_name: "Example".into(),
            shared_pkg_count: 1,
            status: PromptStatusKind::GrantedRestartFailed {
                reason: "no_launcher".into(),
            },
            auto_cancel_ms: 6000,
        };
        write_frame(&mut buf, &status).unwrap();

        let mut cursor = Cursor::new(buf);
        let decoded1: SupervisorToHost = read_frame(&mut cursor).unwrap().unwrap();
        let decoded2: SupervisorToHost = read_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded1, msg);
        assert_eq!(decoded2, status);
        assert!(
            read_frame::<_, SupervisorToHost>(&mut cursor)
                .unwrap()
                .is_none()
        );
    }
}
