//! `ksuprompt-authorize`: standalone KernelSU authorization & app restart helper.
//!
//! Runs as root (`uid=0`), forks a short-lived child that drops supplementary groups and
//! switches GID/UID to the KernelSU Manager UID, obtains `[ksu_driver]` via KernelSU's
//! `setresuid` hook (falling back to `SYS_reboot` magic kprobe), performs `GET_APP_PROFILE`,
//! `SET_APP_PROFILE` (with Manager-compatible default root profile encoding), and readback
//! verification before exiting. Optionally force-stops and launches the target app in the
//! parent root process for the target userId.

use anyhow::{Context, Result, bail};
use ksu_uapi::{
    AppProfile, KSU_INVALID_APPID, KsuDriver, packages_for_appid_from_list, uid_app_id, uid_user_id,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::process::Command;

#[derive(Debug, Serialize, Deserialize)]
struct GrantChildResult {
    ok: bool,
    error: Option<String>,
    key: String,
    allow_su_readback: bool,
    existed_before: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct GrantOutput {
    uid: u32,
    user_id: u32,
    key: String,
    granted: bool,
    existed_before: bool,
    stopped_packages: Vec<String>,
    restarted: bool,
    launched_component: Option<String>,
    restart_note: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct StatusOutput {
    uid: u32,
    granted_root: bool,
    profile_exists: bool,
    profile_key: Option<String>,
    profile_allow_su: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize)]
struct InfoOutput {
    version: u32,
    uapi_version: u32,
    flags: u32,
    manager_appid: u32,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("ksuprompt-authorize error: {err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(subcmd) = args.first().map(String::as_str) else {
        print_usage();
        bail!("missing subcommand");
    };

    match subcmd {
        "info" => cmd_info(),
        "status" => cmd_status(&args[1..]),
        "grant" => cmd_grant(&args[1..]),
        "-h" | "--help" => {
            print_usage();
            Ok(())
        }
        other => {
            print_usage();
            bail!("unknown subcommand: {other}");
        }
    }
}

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         ksuprompt-authorize info\n  \
         ksuprompt-authorize status --uid <uid> [--manager-uid <uid>]\n  \
         ksuprompt-authorize grant --uid <uid> [--key <pkg>] [--manager-uid <uid>] [--restart] [--package <pkg>]... [--launch <pkg/cls>]"
    );
}

fn resolve_manager_uid(override_uid: Option<u32>) -> Result<u32> {
    if let Some(uid) = override_uid {
        return Ok(uid);
    }
    let driver = KsuDriver::open().context("open ksu_driver as root")?;
    let appid = driver.get_manager_appid().context("GET_MANAGER_APPID")?;
    if appid == KSU_INVALID_APPID {
        bail!("KernelSU manager appid is invalid (manager not installed?)");
    }
    Ok(appid)
}

fn resolve_fallback_key(uid: u32) -> Result<String> {
    let app_id = uid_app_id(uid);
    let content = fs::read_to_string("/data/system/packages.list")
        .context("read /data/system/packages.list to resolve fallback key")?;
    let pkgs = packages_for_appid_from_list(&content, app_id);
    pkgs.into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no package found for appId {app_id} in packages.list"))
}

fn cmd_info() -> Result<()> {
    let driver = KsuDriver::open().context("open ksu_driver")?;
    let info = driver.get_info()?;
    let manager_appid = driver.get_manager_appid().unwrap_or(KSU_INVALID_APPID);
    let out = InfoOutput {
        version: info.version,
        uapi_version: info.uapi_version,
        flags: info.flags,
        manager_appid,
    };
    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}

fn cmd_status(args: &[String]) -> Result<()> {
    let mut uid: Option<u32> = None;
    let mut manager_uid: Option<u32> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--uid" => {
                i += 1;
                uid = Some(args.get(i).context("missing --uid value")?.parse()?);
            }
            "--manager-uid" => {
                i += 1;
                manager_uid = Some(
                    args.get(i)
                        .context("missing --manager-uid value")?
                        .parse()?,
                );
            }
            other => bail!("unknown flag: {other}"),
        }
        i += 1;
    }
    let uid = uid.context("--uid is required")?;
    let driver = KsuDriver::open().context("open ksu_driver")?;
    let granted_root = driver.is_uid_granted_root(uid)?;
    drop(driver);

    let mgr_uid = resolve_manager_uid(manager_uid)?;
    let (exists, key, allow_su) = run_in_manager_child(
        mgr_uid,
        || -> Result<(bool, Option<String>, Option<bool>)> {
            let drv = KsuDriver::open().context("open ksu_driver in manager child")?;
            match drv.get_app_profile(uid as i32)? {
                Some(p) => Ok((true, Some(p.key_str().to_string()), Some(p.allow_su))),
                None => Ok((false, None, None)),
            }
        },
    )?;

    let out = StatusOutput {
        uid,
        granted_root,
        profile_exists: exists,
        profile_key: key,
        profile_allow_su: allow_su,
    };
    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}

fn cmd_grant(args: &[String]) -> Result<()> {
    let mut uid: Option<u32> = None;
    let mut key: Option<String> = None;
    let mut manager_uid: Option<u32> = None;
    let mut restart = false;
    let mut packages: Vec<String> = Vec::new();
    let mut launch_component: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--uid" => {
                i += 1;
                uid = Some(args.get(i).context("missing --uid value")?.parse()?);
            }
            "--key" => {
                i += 1;
                key = Some(args.get(i).context("missing --key value")?.clone());
            }
            "--manager-uid" => {
                i += 1;
                manager_uid = Some(
                    args.get(i)
                        .context("missing --manager-uid value")?
                        .parse()?,
                );
            }
            "--restart" => {
                restart = true;
            }
            "--package" => {
                i += 1;
                packages.push(args.get(i).context("missing --package value")?.clone());
            }
            "--launch" => {
                i += 1;
                launch_component = Some(args.get(i).context("missing --launch value")?.clone());
            }
            other => bail!("unknown flag: {other}"),
        }
        i += 1;
    }

    let uid = uid.context("--uid is required")?;
    let user_id = uid_user_id(uid);
    let mgr_uid = resolve_manager_uid(manager_uid)?;
    let chosen_key = match key {
        Some(k) if !k.is_empty() => k,
        _ => resolve_fallback_key(uid)?,
    };

    let child_res = run_in_manager_child(mgr_uid, || -> Result<GrantChildResult> {
        let drv = KsuDriver::open().context("open ksu_driver in manager child")?;
        let existing = drv.get_app_profile(uid as i32)?;
        let existed_before = existing.is_some();
        let profile = match existing {
            Some(mut p) => {
                if p.key_str().is_empty() {
                    p.set_key(&chosen_key)?;
                }
                p.curr_uid = uid as i32;
                p.apply_default_root_grant();
                p
            }
            None => AppProfile::default_root_grant(&chosen_key, uid as i32)?,
        };
        let final_key = profile.key_str().to_string();
        drv.set_app_profile(&profile)?;
        let readback = drv
            .get_app_profile(uid as i32)?
            .ok_or_else(|| anyhow::anyhow!("readback GET_APP_PROFILE returned ENOENT after SET"))?;
        Ok(GrantChildResult {
            ok: readback.allow_su,
            error: if readback.allow_su {
                None
            } else {
                Some("readback allow_su was false".into())
            },
            key: final_key,
            allow_su_readback: readback.allow_su,
            existed_before,
        })
    })?;

    if !child_res.ok || !child_res.allow_su_readback {
        bail!(
            "authorization readback failed for uid={uid}: {}",
            child_res.error.unwrap_or_else(|| "unknown error".into())
        );
    }

    let mut stopped_packages = Vec::new();
    let mut restarted = false;
    let mut launched_component = None;
    let mut restart_note = None;

    if restart {
        if packages.is_empty() {
            packages.push(child_res.key.clone());
        }
        for pkg in &packages {
            // Capture output so `am` never pollutes our JSON stdout.
            let output = Command::new("/system/bin/am")
                .args(["force-stop", "--user", &user_id.to_string(), pkg])
                .output();
            if let Ok(o) = output
                && o.status.success()
            {
                stopped_packages.push(pkg.clone());
            }
        }

        let target_component = launch_component.or_else(|| {
            packages
                .iter()
                .find_map(|pkg| resolve_launcher_component(user_id, pkg))
        });

        if let Some(comp) = target_component {
            let output = Command::new("/system/bin/am")
                .args([
                    "start",
                    "--user",
                    &user_id.to_string(),
                    "-a",
                    "android.intent.action.MAIN",
                    "-c",
                    "android.intent.category.LAUNCHER",
                    "-n",
                    &comp,
                    "-f",
                    "0x10200000",
                ])
                .output();
            match output {
                Ok(o) if o.status.success() => {
                    restarted = true;
                    launched_component = Some(comp);
                }
                Ok(o) => {
                    restart_note = Some(format!("am start exited with status {}", o.status));
                }
                Err(e) => {
                    restart_note = Some(format!("am start failed: {e}"));
                }
            }
        } else {
            restart_note = Some("no launcher activity found for user".into());
        }
    }

    let out = GrantOutput {
        uid,
        user_id,
        key: child_res.key,
        granted: true,
        existed_before: child_res.existed_before,
        stopped_packages,
        restarted,
        launched_component,
        restart_note,
    };
    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}

fn resolve_launcher_component(user_id: u32, pkg: &str) -> Option<String> {
    let output = Command::new("/system/bin/cmd")
        .args([
            "package",
            "resolve-activity",
            "--brief",
            "--user",
            &user_id.to_string(),
            "-a",
            "android.intent.action.MAIN",
            "-c",
            "android.intent.category.LAUNCHER",
            pkg,
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines().rev() {
        let trimmed = line.trim();
        if trimmed.contains('/') && !trimmed.starts_with("priority=") && !trimmed.contains(' ') {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Forks a short-lived child process, switches its credentials cleanly to `manager_uid`
/// (triggering KernelSU's `setresuid` hook to install `[ksu_driver]`), runs `f`, and
/// returns the serialized result over a pipe.
fn run_in_manager_child<T, F>(manager_uid: u32, f: F) -> Result<T>
where
    T: Serialize + for<'de> Deserialize<'de>,
    F: FnOnce() -> Result<T>,
{
    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error()).context("pipe2");
    }
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(std::io::Error::last_os_error()).context("fork manager child");
    }

    if pid == 0 {
        // Child process: drop read end, switch identity to manager_uid, execute, write JSON, _exit.
        drop(read_fd);
        let mut writer = std::fs::File::from(write_fd);
        let outcome: Result<T, String> = (|| {
            switch_to_manager_identity(manager_uid).map_err(|e| format!("{e:#}"))?;
            f().map_err(|e| format!("{e:#}"))
        })();
        let payload =
            serde_json::to_vec(&outcome).unwrap_or_else(|_| b"{\"Err\":\"serialize\"}".to_vec());
        let _ = writer.write_all(&payload);
        let _ = writer.flush();
        unsafe { libc::_exit(if outcome.is_ok() { 0 } else { 2 }) };
    }

    // Parent process
    drop(write_fd);
    let mut reader = std::fs::File::from(read_fd);
    let mut buf = Vec::new();
    reader
        .read_to_end(&mut buf)
        .context("read manager child pipe")?;

    let mut status: libc::c_int = 0;
    loop {
        let w = unsafe { libc::waitpid(pid, &mut status, 0) };
        if w < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("waitpid manager child");
        }
        break;
    }

    if buf.is_empty() {
        bail!("manager child exited without output (wait status={status:#x})");
    }
    let outcome: std::result::Result<T, String> =
        serde_json::from_slice(&buf).context("decode manager child response")?;
    outcome.map_err(|msg| anyhow::anyhow!("{msg}"))
}

fn switch_to_manager_identity(manager_uid: u32) -> Result<()> {
    // 1. Clear all supplementary groups.
    if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("setgroups(0)");
    }
    // 2. Switch real, effective, saved GID.
    if unsafe { libc::setresgid(manager_uid, manager_uid, manager_uid) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("setresgid({manager_uid})"));
    }
    // 3. Switch real, effective, saved UID -> triggers KernelSU `ksu_hook_setresuid` -> `ksu_install_fd()`.
    if unsafe { libc::setresuid(manager_uid, manager_uid, manager_uid) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("setresuid({manager_uid})"));
    }
    Ok(())
}
