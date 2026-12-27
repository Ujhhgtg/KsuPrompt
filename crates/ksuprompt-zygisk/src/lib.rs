//! Pure-Rust Zygisk API v4 module (`zygisk/arm64-v8a.so`).
//!
//! Uses the exact Vector/LSPosed `activity` Binder bridge pattern:
//! - App processes: immediately requests `DLCLOSE_MODULE_LIBRARY` in `postAppSpecialize`,
//!   leaving zero footprint in any app process.
//! - `system_server`: installs a chained `JNINativeInterface::CallBooleanMethodV` override
//!   via `art::JNIEnvExt::SetTableOverride` (chaining cleanly with Vector/LSPosed in either
//!   load order). When root (`uid == 0`) sends transaction code `_KSP` to any Binder in
//!   `system_server` (e.g., `"activity"`) with interface token
//!   `"dev.ujhhgtg.ksuprompt.ISystemBridge"`, replies directly with `system_server`'s
//!   `IApplicationThread` binder, activity token, and PID.
//!
//! Benefits:
//! - Zero `ServiceManager.addService` or `default_android_service` SELinux rules needed
//!   (fully compatible with ColorOS / OnePlus QSPM HIDL fallback and Android 12–17).
//! - Zero background threads running in `system_server`.
//! - Works seamlessly on normal boot, late-load (when Zygisk supports it), and repeated
//!   KernelSU emulated soft reboots.

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use std::ffi::{CStr, CString, c_char, c_int, c_long, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

const ZYGISK_API_VERSION: c_long = 4;
const OPT_DLCLOSE_MODULE_LIBRARY: c_int = 1;

const BRIDGE_INTERFACE_TOKEN: &str = "dev.ujhhgtg.ksuprompt.ISystemBridge";
/// Matches `BridgeService.TX_GET_SYSTEM_CONTEXT` in `ksuprompt-host`.
const TX_GET_SYSTEM_CONTEXT: jint =
    ((b'_' as jint) << 24) | ((b'K' as jint) << 16) | ((b'S' as jint) << 8) | (b'P' as jint);
/// Matches `BridgeService.TX_ALLOW_LIVE_PROMOTION` in `ksuprompt-host`.
const TX_ALLOW_LIVE_PROMOTION: jint =
    ((b'_' as jint) << 24) | ((b'K' as jint) << 16) | ((b'S' as jint) << 8) | (b'L' as jint);

const SET_TABLE_OVERRIDE_SYM: &str = "_ZN3art9JNIEnvExt16SetTableOverrideEPK18JNINativeInterface";

// --- Exact JNI FFI types verified against Android NDK r29 jni.h ---

pub type jboolean = u8;
pub type jint = i32;
pub type jlong = i64;
pub type jobject = *mut c_void;
pub type jclass = jobject;
pub type jstring = jobject;
pub type jarray = jobject;
pub type jintArray = jarray;
pub type jobjectArray = jarray;
pub type jmethodID = *mut c_void;
pub type jfieldID = *mut c_void;
pub type jvalue = u64;

const JNI_TRUE: jboolean = 1;
const JNI_FALSE: jboolean = 0;

/// Exact pointer count of `struct JNINativeInterface` in Android NDK r29 `jni.h`.
const JNI_TABLE_SLOTS: usize = 233;

pub type JNIEnv = *const *const c_void;

// Verified slot indices from Android NDK jni.h:
const JNI_FIND_CLASS: usize = 6;
const JNI_EXCEPTION_CLEAR: usize = 17;
const JNI_NEW_GLOBAL_REF: usize = 21;
const JNI_DELETE_LOCAL_REF: usize = 23;
const JNI_GET_OBJECT_CLASS: usize = 31;
const JNI_GET_METHOD_ID: usize = 33;
const JNI_CALL_OBJECT_METHOD_A: usize = 36;
const JNI_CALL_BOOLEAN_METHOD_V: usize = 38;
const JNI_CALL_INT_METHOD_A: usize = 51;
const JNI_CALL_VOID_METHOD_A: usize = 63;
const JNI_GET_FIELD_ID: usize = 94;
const JNI_GET_OBJECT_FIELD: usize = 95;
const JNI_GET_STATIC_METHOD_ID: usize = 113;
const JNI_CALL_STATIC_OBJECT_METHOD_A: usize = 116;
const JNI_CALL_STATIC_INT_METHOD_A: usize = 131;
const JNI_CALL_STATIC_LONG_METHOD_A: usize = 134;
const JNI_CALL_STATIC_VOID_METHOD_A: usize = 143;
const JNI_NEW_STRING_UTF: usize = 167;
const JNI_EXCEPTION_CHECK: usize = 228;

/// ARM64 AAPCS64 `va_list` (`struct __va_list`), passed by value (32 bytes).
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ArchVaList {
    stack: *const u8,
    gr_top: *const u8,
    vr_top: *const u8,
    gr_offs: i32,
    vr_offs: i32,
}

#[cfg(not(target_arch = "aarch64"))]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ArchVaList {
    opaque: *mut c_void,
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn va_arg_u64(va: &mut ArchVaList) -> u64 {
    if va.gr_offs < 0 {
        let offs = va.gr_offs;
        va.gr_offs = offs + 8;
        if va.gr_offs <= 0 {
            return unsafe { *(va.gr_top.offset(offs as isize) as *const u64) };
        }
    }
    let ptr = va.stack as *const u64;
    va.stack = unsafe { va.stack.add(8) };
    unsafe { *ptr }
}

#[cfg(not(target_arch = "aarch64"))]
#[inline]
unsafe fn va_arg_u64(_va: &mut ArchVaList) -> u64 {
    0
}

type CallBooleanMethodVFn =
    unsafe extern "C" fn(*mut JNIEnv, jobject, jmethodID, ArchVaList) -> jboolean;
type SetTableOverrideFn = unsafe extern "C" fn(*const *const c_void);

#[repr(C)]
pub struct JNINativeMethod {
    pub name: *const c_char,
    pub signature: *const c_char,
    pub fnPtr: *mut c_void,
}

// --- Zygisk API v4 exact ABI ---

#[repr(C)]
pub struct AppSpecializeArgs {
    pub uid: *mut jint,
    pub gid: *mut jint,
    pub gids: *mut jintArray,
    pub runtime_flags: *mut jint,
    pub rlimits: *mut jobjectArray,
    pub mount_external: *mut jint,
    pub se_info: *mut jstring,
    pub nice_name: *mut jstring,
    pub instruction_set: *mut jstring,
    pub app_data_dir: *mut jstring,
    pub fds_to_ignore: *const *mut jintArray,
    pub is_child_zygote: *const *mut jboolean,
    pub is_top_app: *const *mut jboolean,
    pub pkg_data_info_list: *const *mut jobjectArray,
    pub whitelisted_data_info_list: *const *mut jobjectArray,
    pub mount_data_dirs: *const *mut jboolean,
    pub mount_storage_dirs: *const *mut jboolean,
}

#[repr(C)]
pub struct ServerSpecializeArgs {
    pub uid: *mut jint,
    pub gid: *mut jint,
    pub gids: *mut jintArray,
    pub runtime_flags: *mut jint,
    pub permitted_capabilities: *mut jlong,
    pub effective_capabilities: *mut jlong,
}

#[repr(C)]
pub struct ModuleAbi {
    pub api_version: c_long,
    pub impl_ptr: *mut c_void,
    pub pre_app_specialize: unsafe extern "C" fn(*mut c_void, *mut AppSpecializeArgs),
    pub post_app_specialize: unsafe extern "C" fn(*mut c_void, *const AppSpecializeArgs),
    pub pre_server_specialize: unsafe extern "C" fn(*mut c_void, *mut ServerSpecializeArgs),
    pub post_server_specialize: unsafe extern "C" fn(*mut c_void, *const ServerSpecializeArgs),
}

#[repr(C)]
pub struct ApiTable {
    pub impl_ptr: *mut c_void,
    pub register_module: Option<unsafe extern "C" fn(*mut ApiTable, *mut ModuleAbi) -> bool>,
    pub hook_jni_native_methods:
        Option<unsafe extern "C" fn(*mut JNIEnv, *const c_char, *mut JNINativeMethod, c_int)>,
    pub plt_hook_register: Option<
        unsafe extern "C" fn(
            libc::dev_t,
            libc::ino_t,
            *const c_char,
            *mut c_void,
            *mut *mut c_void,
        ),
    >,
    pub exempt_fd: Option<unsafe extern "C" fn(c_int) -> bool>,
    pub plt_hook_commit: Option<unsafe extern "C" fn() -> bool>,
    pub connect_companion: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    pub set_option: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    pub get_module_dir: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    pub get_flags: Option<unsafe extern "C" fn(*mut c_void) -> u32>,
}

struct ModuleState {
    api: *mut ApiTable,
    env: *mut JNIEnv,
}

struct HookContext {
    exec_transact_mid: jmethodID,
    binder_cls: jclass,
    get_calling_uid_mid: jmethodID,
    binder_clear_id_mid: jmethodID,
    binder_restore_id_mid: jmethodID,
    parcel_cls: jclass,
    parcel_obtain_long_mid: jmethodID,
    parcel_enforce_iface_mid: jmethodID,
    parcel_read_int_mid: jmethodID,
    parcel_write_no_exc_mid: jmethodID,
    parcel_write_binder_mid: jmethodID,
    parcel_write_int_mid: jmethodID,
    parcel_recycle_mid: jmethodID,
    class_get_loader_mid: jmethodID,
    loader_load_class_mid: jmethodID,
    at_cls: jclass,
    current_at_mid: jmethodID,
    get_app_thread_mid: jmethodID,
    get_sys_ctx_mid: jmethodID,
    get_activity_token_mid: jmethodID,
    orig_call_boolean_method_v: CallBooleanMethodVFn,
}

static MODULE_STATE: AtomicPtr<ModuleState> = AtomicPtr::new(ptr::null_mut());
static HOOK_CTX: AtomicPtr<HookContext> = AtomicPtr::new(ptr::null_mut());
static HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);
static mut HOOKED_JNI_TABLE: [*const c_void; JNI_TABLE_SLOTS] = [ptr::null(); JNI_TABLE_SLOTS];

#[cfg(target_os = "android")]
#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

const LOG_INFO: c_int = 4;
const LOG_WARN: c_int = 5;
const LOG_ERROR: c_int = 6;

fn log_msg(prio: c_int, msg: &str) {
    #[cfg(target_os = "android")]
    {
        if let (Ok(tag), Ok(text)) = (CString::new("KsuPromptZygisk"), CString::new(msg)) {
            unsafe {
                __android_log_write(prio, tag.as_ptr(), text.as_ptr());
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (prio, msg);
    }
}

static mut MODULE_ABI: ModuleAbi = ModuleAbi {
    api_version: ZYGISK_API_VERSION,
    impl_ptr: ptr::null_mut(),
    pre_app_specialize,
    post_app_specialize,
    pre_server_specialize,
    post_server_specialize,
};

/// Zygisk API v4 module entry point.
///
/// # Safety
/// Must only be invoked by a Zygisk loader with valid `table` and `env` pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zygisk_module_entry(table: *mut ApiTable, env: *mut JNIEnv) {
    if table.is_null() || env.is_null() {
        return;
    }
    let state = Box::into_raw(Box::new(ModuleState { api: table, env }));
    MODULE_STATE.store(state, Ordering::SeqCst);
    unsafe {
        MODULE_ABI.impl_ptr = state as *mut c_void;
        if let Some(register) = (*table).register_module {
            let _ = register(table, ptr::addr_of_mut!(MODULE_ABI));
        }
    }
}

unsafe extern "C" fn pre_app_specialize(_impl: *mut c_void, _args: *mut AppSpecializeArgs) {}

unsafe extern "C" fn post_app_specialize(impl_ptr: *mut c_void, _args: *const AppSpecializeArgs) {
    let state = impl_ptr as *mut ModuleState;
    if !state.is_null() {
        unsafe {
            let api = (*state).api;
            if !api.is_null()
                && let Some(set_opt) = (*api).set_option
            {
                set_opt((*api).impl_ptr, OPT_DLCLOSE_MODULE_LIBRARY);
            }
        }
    }
}

unsafe extern "C" fn pre_server_specialize(_impl: *mut c_void, _args: *mut ServerSpecializeArgs) {}

unsafe extern "C" fn post_server_specialize(
    impl_ptr: *mut c_void,
    _args: *const ServerSpecializeArgs,
) {
    if HOOK_INSTALLED.swap(true, Ordering::SeqCst) {
        return;
    }
    let state = impl_ptr as *mut ModuleState;
    if state.is_null() {
        return;
    }
    let env = unsafe { (*state).env };
    if env.is_null() {
        return;
    }

    if !unsafe { install_binder_bridge_hook(env) } {
        log_msg(
            LOG_ERROR,
            "Failed to install KsuPrompt Binder bridge hook in system_server",
        );
        unsafe {
            let api = (*state).api;
            if !api.is_null()
                && let Some(set_opt) = (*api).set_option
            {
                set_opt((*api).impl_ptr, OPT_DLCLOSE_MODULE_LIBRARY);
            }
        }
    }
}

unsafe fn install_binder_bridge_hook(env: *mut JNIEnv) -> bool {
    let Some(set_table_override) = resolve_libart_symbol(SET_TABLE_OVERRIDE_SYM) else {
        log_msg(
            LOG_ERROR,
            "Could not resolve art::JNIEnvExt::SetTableOverride in libart.so",
        );
        return false;
    };

    let binder_local = unsafe { jni_find_class(env, "android/os/Binder") };
    let parcel_local = unsafe { jni_find_class(env, "android/os/Parcel") };
    let at_local = unsafe { jni_find_class(env, "android/app/ActivityThread") };
    let ctx_local = unsafe { jni_find_class(env, "android/content/Context") };

    if binder_local.is_null() || parcel_local.is_null() || at_local.is_null() {
        log_msg(
            LOG_ERROR,
            "Failed to find Binder/Parcel/ActivityThread classes",
        );
        return false;
    }

    let binder_cls = unsafe { jni_new_global_ref(env, binder_local) };
    let parcel_cls = unsafe { jni_new_global_ref(env, parcel_local) };
    let at_cls = unsafe { jni_new_global_ref(env, at_local) };
    unsafe {
        jni_del_local_ref(env, binder_local);
        jni_del_local_ref(env, parcel_local);
        jni_del_local_ref(env, at_local);
    }

    let exec_transact_mid =
        unsafe { jni_get_method_id(env, binder_cls, "execTransact", "(IJJI)Z") };
    let get_calling_uid_mid =
        unsafe { jni_get_static_method_id(env, binder_cls, "getCallingUid", "()I") };
    let binder_clear_id_mid =
        unsafe { jni_get_static_method_id(env, binder_cls, "clearCallingIdentity", "()J") };
    let binder_restore_id_mid =
        unsafe { jni_get_static_method_id(env, binder_cls, "restoreCallingIdentity", "(J)V") };
    let parcel_obtain_long_mid =
        unsafe { jni_get_static_method_id(env, parcel_cls, "obtain", "(J)Landroid/os/Parcel;") };
    let parcel_enforce_iface_mid =
        unsafe { jni_get_method_id(env, parcel_cls, "enforceInterface", "(Ljava/lang/String;)V") };
    let parcel_read_int_mid = unsafe { jni_get_method_id(env, parcel_cls, "readInt", "()I") };
    let parcel_write_no_exc_mid =
        unsafe { jni_get_method_id(env, parcel_cls, "writeNoException", "()V") };
    let parcel_write_binder_mid = unsafe {
        jni_get_method_id(
            env,
            parcel_cls,
            "writeStrongBinder",
            "(Landroid/os/IBinder;)V",
        )
    };
    let parcel_write_int_mid = unsafe { jni_get_method_id(env, parcel_cls, "writeInt", "(I)V") };
    let parcel_recycle_mid = unsafe { jni_get_method_id(env, parcel_cls, "recycle", "()V") };

    let class_local = unsafe { jni_find_class(env, "java/lang/Class") };
    let loader_local = unsafe { jni_find_class(env, "java/lang/ClassLoader") };
    let class_get_loader_mid = if !class_local.is_null() {
        let mid = unsafe {
            jni_get_method_id(
                env,
                class_local,
                "getClassLoader",
                "()Ljava/lang/ClassLoader;",
            )
        };
        unsafe { jni_del_local_ref(env, class_local) };
        mid
    } else {
        ptr::null_mut()
    };
    let loader_load_class_mid = if !loader_local.is_null() {
        let mid = unsafe {
            jni_get_method_id(
                env,
                loader_local,
                "loadClass",
                "(Ljava/lang/String;)Ljava/lang/Class;",
            )
        };
        unsafe { jni_del_local_ref(env, loader_local) };
        mid
    } else {
        ptr::null_mut()
    };

    let current_at_mid = unsafe {
        jni_get_static_method_id(
            env,
            at_cls,
            "currentActivityThread",
            "()Landroid/app/ActivityThread;",
        )
    };
    let get_app_thread_mid = unsafe {
        jni_get_method_id(
            env,
            at_cls,
            "getApplicationThread",
            "()Landroid/app/ActivityThread$ApplicationThread;",
        )
    };
    let get_sys_ctx_mid = unsafe {
        jni_get_method_id(
            env,
            at_cls,
            "getSystemContext",
            "()Landroid/app/ContextImpl;",
        )
    };
    let get_activity_token_mid = if !ctx_local.is_null() {
        let mid = unsafe {
            jni_get_method_id(env, ctx_local, "getActivityToken", "()Landroid/os/IBinder;")
        };
        unsafe { jni_del_local_ref(env, ctx_local) };
        mid
    } else {
        ptr::null_mut()
    };

    if exec_transact_mid.is_null()
        || get_calling_uid_mid.is_null()
        || parcel_obtain_long_mid.is_null()
        || parcel_enforce_iface_mid.is_null()
        || parcel_write_no_exc_mid.is_null()
        || parcel_write_binder_mid.is_null()
        || parcel_write_int_mid.is_null()
        || parcel_recycle_mid.is_null()
        || current_at_mid.is_null()
        || get_app_thread_mid.is_null()
    {
        log_msg(
            LOG_ERROR,
            "Failed to resolve required Binder/Parcel/ActivityThread method IDs",
        );
        return false;
    }

    // Copy current JNI function table (chaining cleanly if Vector/LSPosed already overrode it).
    let cur_table: *const *const c_void = unsafe { *env };
    let orig_fn: CallBooleanMethodVFn =
        unsafe { std::mem::transmute(*cur_table.add(JNI_CALL_BOOLEAN_METHOD_V)) };

    let ctx = Box::into_raw(Box::new(HookContext {
        exec_transact_mid,
        binder_cls,
        get_calling_uid_mid,
        binder_clear_id_mid,
        binder_restore_id_mid,
        parcel_cls,
        parcel_obtain_long_mid,
        parcel_enforce_iface_mid,
        parcel_read_int_mid,
        parcel_write_no_exc_mid,
        parcel_write_binder_mid,
        parcel_write_int_mid,
        parcel_recycle_mid,
        class_get_loader_mid,
        loader_load_class_mid,
        at_cls,
        current_at_mid,
        get_app_thread_mid,
        get_sys_ctx_mid,
        get_activity_token_mid,
        orig_call_boolean_method_v: orig_fn,
    }));
    HOOK_CTX.store(ctx, Ordering::Release);

    unsafe {
        ptr::copy_nonoverlapping(
            cur_table,
            ptr::addr_of_mut!(HOOKED_JNI_TABLE[0]),
            JNI_TABLE_SLOTS,
        );
        HOOKED_JNI_TABLE[JNI_CALL_BOOLEAN_METHOD_V] =
            call_boolean_method_v_hook as *const () as *const c_void;
        let set_override: SetTableOverrideFn = std::mem::transmute(set_table_override);
        set_override(ptr::addr_of!(HOOKED_JNI_TABLE[0]));
    }

    log_msg(
        LOG_INFO,
        "Installed KsuPrompt Binder bridge hook in system_server",
    );
    true
}

unsafe extern "C" fn call_boolean_method_v_hook(
    env: *mut JNIEnv,
    obj: jobject,
    method_id: jmethodID,
    args: ArchVaList,
) -> jboolean {
    let ctx_ptr = HOOK_CTX.load(Ordering::Acquire);
    if ctx_ptr.is_null() {
        return JNI_FALSE;
    }
    let ctx = unsafe { &*ctx_ptr };

    if method_id == ctx.exec_transact_mid {
        let mut va_copy = args;
        let code = unsafe { va_arg_u64(&mut va_copy) } as jint;
        if code == TX_GET_SYSTEM_CONTEXT {
            let data_obj = unsafe { va_arg_u64(&mut va_copy) } as jlong;
            let reply_obj = unsafe { va_arg_u64(&mut va_copy) } as jlong;
            let _flags = unsafe { va_arg_u64(&mut va_copy) } as jint;
            if unsafe { handle_ksuprompt_transact(env, ctx, data_obj, reply_obj) } {
                return JNI_TRUE;
            }
        } else if code == TX_ALLOW_LIVE_PROMOTION {
            let data_obj = unsafe { va_arg_u64(&mut va_copy) } as jlong;
            let reply_obj = unsafe { va_arg_u64(&mut va_copy) } as jlong;
            let _flags = unsafe { va_arg_u64(&mut va_copy) } as jint;
            if unsafe { handle_allow_live_promotion(env, obj, ctx, data_obj, reply_obj) } {
                return JNI_TRUE;
            }
        }
    }

    unsafe { (ctx.orig_call_boolean_method_v)(env, obj, method_id, args) }
}

unsafe fn handle_ksuprompt_transact(
    env: *mut JNIEnv,
    ctx: &HookContext,
    data_obj: jlong,
    reply_obj: jlong,
) -> bool {
    if data_obj == 0 || reply_obj == 0 {
        return false;
    }

    // Only root (uid == 0) may request system_server's IApplicationThread.
    let calling_uid =
        unsafe { jni_call_static_int(env, ctx.binder_cls, ctx.get_calling_uid_mid, &[]) };
    if calling_uid != 0 {
        log_msg(
            LOG_WARN,
            &format!("Rejecting _KSP bridge call from non-root callingUid={calling_uid}"),
        );
        return false;
    }

    let data = unsafe {
        jni_call_static_obj(
            env,
            ctx.parcel_cls,
            ctx.parcel_obtain_long_mid,
            &[data_obj as jvalue],
        )
    };
    let reply = unsafe {
        jni_call_static_obj(
            env,
            ctx.parcel_cls,
            ctx.parcel_obtain_long_mid,
            &[reply_obj as jvalue],
        )
    };
    if data.is_null() || reply.is_null() {
        unsafe {
            if !data.is_null() {
                jni_call_void(env, data, ctx.parcel_recycle_mid, &[]);
                jni_del_local_ref(env, data);
            }
            if !reply.is_null() {
                jni_call_void(env, reply, ctx.parcel_recycle_mid, &[]);
                jni_del_local_ref(env, reply);
            }
        }
        return false;
    }

    let mut handled = false;
    let iface = unsafe { jni_new_string(env, BRIDGE_INTERFACE_TOKEN) };
    if !iface.is_null()
        && unsafe { jni_call_void(env, data, ctx.parcel_enforce_iface_mid, &[iface as jvalue]) }
    {
        let at = unsafe { jni_call_static_obj(env, ctx.at_cls, ctx.current_at_mid, &[]) };
        if !at.is_null() {
            let app_thread = unsafe { jni_call_obj(env, at, ctx.get_app_thread_mid, &[]) };
            if !app_thread.is_null() {
                let at_obj_cls = unsafe { jni_get_object_class(env, app_thread) };
                let as_binder_mid = if !at_obj_cls.is_null() {
                    unsafe {
                        jni_get_method_id(env, at_obj_cls, "asBinder", "()Landroid/os/IBinder;")
                    }
                } else {
                    ptr::null_mut()
                };
                let at_binder = if !as_binder_mid.is_null() {
                    unsafe { jni_call_obj(env, app_thread, as_binder_mid, &[]) }
                } else {
                    app_thread
                };

                let mut act_token: jobject = ptr::null_mut();
                if !ctx.get_sys_ctx_mid.is_null() && !ctx.get_activity_token_mid.is_null() {
                    let sys_ctx = unsafe { jni_call_obj(env, at, ctx.get_sys_ctx_mid, &[]) };
                    if !sys_ctx.is_null() {
                        act_token =
                            unsafe { jni_call_obj(env, sys_ctx, ctx.get_activity_token_mid, &[]) };
                        unsafe { jni_del_local_ref(env, sys_ctx) };
                    }
                }

                if !at_binder.is_null() {
                    let pid = unsafe { libc::getpid() } as jint;
                    let ok1 =
                        unsafe { jni_call_void(env, reply, ctx.parcel_write_no_exc_mid, &[]) };
                    let ok2 = ok1
                        && unsafe {
                            jni_call_void(
                                env,
                                reply,
                                ctx.parcel_write_binder_mid,
                                &[at_binder as jvalue],
                            )
                        };
                    let ok3 = ok2
                        && unsafe {
                            jni_call_void(
                                env,
                                reply,
                                ctx.parcel_write_binder_mid,
                                &[act_token as jvalue],
                            )
                        };
                    let ok4 = ok3
                        && unsafe {
                            jni_call_void(
                                env,
                                reply,
                                ctx.parcel_write_int_mid,
                                &[pid as u32 as jvalue],
                            )
                        };
                    if ok4 {
                        handled = true;
                        log_msg(
                            LOG_INFO,
                            "Dispatched IApplicationThread to ksuprompt-host via activity bridge",
                        );
                    } else {
                        log_msg(LOG_WARN, "Failed writing bridge reply parcel");
                    }
                }

                unsafe {
                    if !act_token.is_null() {
                        jni_del_local_ref(env, act_token);
                    }
                    if at_binder != app_thread && !at_binder.is_null() {
                        jni_del_local_ref(env, at_binder);
                    }
                    if !at_obj_cls.is_null() {
                        jni_del_local_ref(env, at_obj_cls);
                    }
                    jni_del_local_ref(env, app_thread);
                }
            }
            unsafe { jni_del_local_ref(env, at) };
        }
    }

    unsafe {
        if !iface.is_null() {
            jni_del_local_ref(env, iface);
        }
        jni_call_void(env, data, ctx.parcel_recycle_mid, &[]);
        jni_call_void(env, reply, ctx.parcel_recycle_mid, &[]);
        jni_del_local_ref(env, data);
        jni_del_local_ref(env, reply);
    }
    handled
}

/// Grants `OP_POST_PROMOTED_NOTIFICATIONS` (`MODE_ALLOWED`) for `target_uid` inside
/// `system_server` via `AppOpsManagerInternal.setUidModeFromPermissionPolicy(..., ppsCallback)`
/// so `PermissionPolicyService` ignores the change and does not asynchronously reset it for
/// packages (like `com.android.shell`) that do not declare `POST_PROMOTED_NOTIFICATIONS`.
unsafe fn handle_allow_live_promotion(
    env: *mut JNIEnv,
    target_binder: jobject,
    ctx: &HookContext,
    data_obj: jlong,
    reply_obj: jlong,
) -> bool {
    if data_obj == 0 || reply_obj == 0 {
        return false;
    }

    let calling_uid =
        unsafe { jni_call_static_int(env, ctx.binder_cls, ctx.get_calling_uid_mid, &[]) };
    if calling_uid != 0 {
        log_msg(
            LOG_WARN,
            &format!("Rejecting _KSL bridge call from non-root callingUid={calling_uid}"),
        );
        return false;
    }

    let data = unsafe {
        jni_call_static_obj(
            env,
            ctx.parcel_cls,
            ctx.parcel_obtain_long_mid,
            &[data_obj as jvalue],
        )
    };
    let reply = unsafe {
        jni_call_static_obj(
            env,
            ctx.parcel_cls,
            ctx.parcel_obtain_long_mid,
            &[reply_obj as jvalue],
        )
    };
    if data.is_null() || reply.is_null() {
        unsafe {
            if !data.is_null() {
                jni_call_void(env, data, ctx.parcel_recycle_mid, &[]);
                jni_del_local_ref(env, data);
            }
            if !reply.is_null() {
                jni_call_void(env, reply, ctx.parcel_recycle_mid, &[]);
                jni_del_local_ref(env, reply);
            }
        }
        return false;
    }

    let mut handled = false;
    let iface = unsafe { jni_new_string(env, BRIDGE_INTERFACE_TOKEN) };
    if !iface.is_null()
        && unsafe { jni_call_void(env, data, ctx.parcel_enforce_iface_mid, &[iface as jvalue]) }
    {
        let target_uid = if !ctx.parcel_read_int_mid.is_null() {
            unsafe { jni_call_int(env, data, ctx.parcel_read_int_mid, &[]) }
        } else {
            -1
        };
        let granted = if target_uid > 0 {
            unsafe { allow_live_promotion_for_uid(env, target_binder, ctx, target_uid) }
        } else {
            false
        };
        let ok1 = unsafe { jni_call_void(env, reply, ctx.parcel_write_no_exc_mid, &[]) };
        let ok2 = ok1
            && unsafe {
                jni_call_void(
                    env,
                    reply,
                    ctx.parcel_write_int_mid,
                    &[(if granted { 1u32 } else { 0u32 }) as jvalue],
                )
            };
        handled = ok2;
    }

    unsafe {
        if !iface.is_null() {
            jni_del_local_ref(env, iface);
        }
        jni_call_void(env, data, ctx.parcel_recycle_mid, &[]);
        jni_call_void(env, reply, ctx.parcel_recycle_mid, &[]);
        jni_del_local_ref(env, data);
        jni_del_local_ref(env, reply);
    }
    handled
}

unsafe fn load_class_with_loader(
    env: *mut JNIEnv,
    loader: jobject,
    ctx: &HookContext,
    name: &str,
) -> jclass {
    let name_str = unsafe { jni_new_string(env, name) };
    if name_str.is_null() {
        return ptr::null_mut();
    }
    let cls = unsafe { jni_call_obj(env, loader, ctx.loader_load_class_mid, &[name_str as jvalue]) };
    unsafe { jni_del_local_ref(env, name_str) };
    cls
}

unsafe fn allow_live_promotion_for_uid(
    env: *mut JNIEnv,
    target_binder: jobject,
    ctx: &HookContext,
    target_uid: jint,
) -> bool {
    if ctx.binder_clear_id_mid.is_null()
        || ctx.binder_restore_id_mid.is_null()
        || ctx.class_get_loader_mid.is_null()
        || ctx.loader_load_class_mid.is_null()
        || target_binder.is_null()
    {
        return false;
    }

    let aom_cls = unsafe { jni_find_class(env, "android/app/AppOpsManager") };
    if aom_cls.is_null() {
        return false;
    }
    let str_op_mid =
        unsafe { jni_get_static_method_id(env, aom_cls, "strOpToOp", "(Ljava/lang/String;)I") };
    let op_str = unsafe { jni_new_string(env, "android:post_promoted_notifications") };
    let op_code = if !str_op_mid.is_null() && !op_str.is_null() {
        unsafe { jni_call_static_int(env, aom_cls, str_op_mid, &[op_str as jvalue]) }
    } else {
        -1
    };
    unsafe {
        jni_del_local_ref(env, op_str);
        jni_del_local_ref(env, aom_cls);
    }
    if op_code < 0 {
        log_msg(LOG_WARN, "OP_POST_PROMOTED_NOTIFICATIONS unavailable on this OS");
        return false;
    }

    let binder_obj_cls = unsafe { jni_get_object_class(env, target_binder) };
    if binder_obj_cls.is_null() {
        return false;
    }
    let sys_cl = unsafe { jni_call_obj(env, binder_obj_cls, ctx.class_get_loader_mid, &[]) };
    unsafe { jni_del_local_ref(env, binder_obj_cls) };
    if sys_cl.is_null() {
        return false;
    }

    let local_svc_cls =
        unsafe { load_class_with_loader(env, sys_cl, ctx, "com.android.server.LocalServices") };
    let aom_int_cls =
        unsafe { load_class_with_loader(env, sys_cl, ctx, "android.app.AppOpsManagerInternal") };
    let pps_int_cls = unsafe {
        load_class_with_loader(
            env,
            sys_cl,
            ctx,
            "com.android.server.policy.PermissionPolicyInternal",
        )
    };
    unsafe { jni_del_local_ref(env, sys_cl) };

    let mut result = false;
    if !local_svc_cls.is_null() && !aom_int_cls.is_null() && !pps_int_cls.is_null() {
        let get_svc_mid = unsafe {
            jni_get_static_method_id(
                env,
                local_svc_cls,
                "getService",
                "(Ljava/lang/Class;)Ljava/lang/Object;",
            )
        };
        let aom_int = if !get_svc_mid.is_null() {
            unsafe { jni_call_static_obj(env, local_svc_cls, get_svc_mid, &[aom_int_cls as jvalue]) }
        } else {
            ptr::null_mut()
        };
        let pps_int = if !get_svc_mid.is_null() {
            unsafe { jni_call_static_obj(env, local_svc_cls, get_svc_mid, &[pps_int_cls as jvalue]) }
        } else {
            ptr::null_mut()
        };

        if !aom_int.is_null() && !pps_int.is_null() {
            let pps_int_obj_cls = unsafe { jni_get_object_class(env, pps_int) };
            let this0_fid = if !pps_int_obj_cls.is_null() {
                unsafe {
                    jni_get_field_id(
                        env,
                        pps_int_obj_cls,
                        "this$0",
                        "Lcom/android/server/policy/PermissionPolicyService;",
                    )
                }
            } else {
                ptr::null_mut()
            };
            let pps = if !this0_fid.is_null() {
                unsafe { jni_get_obj_field(env, pps_int, this0_fid) }
            } else {
                ptr::null_mut()
            };
            let pps_cls = if !pps.is_null() {
                unsafe { jni_get_object_class(env, pps) }
            } else {
                ptr::null_mut()
            };
            let cb_fid = if !pps_cls.is_null() {
                unsafe {
                    jni_get_field_id(
                        env,
                        pps_cls,
                        "mAppOpsCallback",
                        "Lcom/android/internal/app/IAppOpsCallback;",
                    )
                }
            } else {
                ptr::null_mut()
            };
            let pps_cb = if !cb_fid.is_null() {
                unsafe { jni_get_obj_field(env, pps, cb_fid) }
            } else {
                ptr::null_mut()
            };

            let set_uid_mode_mid = unsafe {
                jni_get_method_id(
                    env,
                    aom_int_cls,
                    "setUidModeFromPermissionPolicy",
                    "(IIILcom/android/internal/app/IAppOpsCallback;)V",
                )
            };

            if !pps_cb.is_null() && !set_uid_mode_mid.is_null() {
                let token = unsafe {
                    jni_call_static_long(env, ctx.binder_cls, ctx.binder_clear_id_mid, &[])
                };
                let ok = unsafe {
                    jni_call_void(
                        env,
                        aom_int,
                        set_uid_mode_mid,
                        &[
                            op_code as u32 as jvalue,
                            target_uid as u32 as jvalue,
                            0u64, // AppOpsManager.MODE_ALLOWED
                            pps_cb as jvalue,
                        ],
                    )
                };
                unsafe {
                    jni_call_static_void(
                        env,
                        ctx.binder_cls,
                        ctx.binder_restore_id_mid,
                        &[token as u64],
                    );
                }
                result = ok;
                if ok {
                    log_msg(
                        LOG_INFO,
                        &format!(
                            "Granted OP_POST_PROMOTED_NOTIFICATIONS (op={op_code}) for uid={target_uid}"
                        ),
                    );
                } else {
                    log_msg(
                        LOG_WARN,
                        &format!("setUidModeFromPermissionPolicy failed for uid={target_uid}"),
                    );
                }
            } else {
                log_msg(
                    LOG_WARN,
                    "Could not resolve PermissionPolicyService.mAppOpsCallback or setUidModeFromPermissionPolicy",
                );
            }

            unsafe {
                jni_del_local_ref(env, pps_cb);
                jni_del_local_ref(env, pps_cls);
                jni_del_local_ref(env, pps);
                jni_del_local_ref(env, pps_int_obj_cls);
            }
        }

        unsafe {
            jni_del_local_ref(env, aom_int);
            jni_del_local_ref(env, pps_int);
        }
    }

    unsafe {
        jni_del_local_ref(env, local_svc_cls);
        jni_del_local_ref(env, aom_int_cls);
        jni_del_local_ref(env, pps_int_cls);
    }
    result
}

// --- ELF64 dynamic symbol resolver for `libart.so` via `dl_iterate_phdr` ---

struct DlSearchCtx {
    target_sym: &'static str,
    found_addr: usize,
}

fn resolve_libart_symbol(symbol: &'static str) -> Option<*const c_void> {
    let mut ctx = DlSearchCtx {
        target_sym: symbol,
        found_addr: 0,
    };
    unsafe {
        libc::dl_iterate_phdr(
            Some(dl_iter_cb),
            (&mut ctx as *mut DlSearchCtx) as *mut c_void,
        );
    }
    if ctx.found_addr != 0 {
        Some(ctx.found_addr as *const c_void)
    } else {
        None
    }
}

unsafe extern "C" fn dl_iter_cb(
    info: *mut libc::dl_phdr_info,
    _size: libc::size_t,
    data: *mut c_void,
) -> c_int {
    if info.is_null() || data.is_null() {
        return 0;
    }
    let info = unsafe { &*info };
    if info.dlpi_name.is_null() {
        return 0;
    }
    let name = unsafe { CStr::from_ptr(info.dlpi_name) }.to_string_lossy();
    if !name.ends_with("/libart.so") && name != "libart.so" {
        return 0;
    }
    let ctx = unsafe { &mut *(data as *mut DlSearchCtx) };
    if let Ok(bytes) = std::fs::read(name.as_ref())
        && let Some(sym_val) = find_elf64_symbol_vaddr(&bytes, ctx.target_sym)
    {
        ctx.found_addr = (info.dlpi_addr as usize).wrapping_add(sym_val as usize);
        return 1;
    }
    0
}

fn find_elf64_symbol_vaddr(bytes: &[u8], target: &str) -> Option<u64> {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
        return None;
    }
    let read_u16 = |off: usize| -> Option<u16> {
        Some(u16::from_le_bytes(
            bytes.get(off..off + 2)?.try_into().ok()?,
        ))
    };
    let read_u32 = |off: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            bytes.get(off..off + 4)?.try_into().ok()?,
        ))
    };
    let read_u64 = |off: usize| -> Option<u64> {
        Some(u64::from_le_bytes(
            bytes.get(off..off + 8)?.try_into().ok()?,
        ))
    };

    let e_shoff = read_u64(40)? as usize;
    let e_shentsize = read_u16(58)? as usize;
    let e_shnum = read_u16(60)? as usize;
    if e_shentsize < 64 || e_shnum == 0 {
        return None;
    }

    const SHT_SYMTAB: u32 = 2;
    const SHT_DYNSYM: u32 = 11;

    for i in 0..e_shnum {
        let base = e_shoff.checked_add(i * e_shentsize)?;
        let sh_type = read_u32(base + 4)?;
        if sh_type != SHT_DYNSYM && sh_type != SHT_SYMTAB {
            continue;
        }
        let sh_offset = read_u64(base + 24)? as usize;
        let sh_size = read_u64(base + 32)? as usize;
        let sh_link = read_u32(base + 40)? as usize;
        let sh_entsize = read_u64(base + 56)?.max(24) as usize;
        if sh_link >= e_shnum {
            continue;
        }
        let str_base = e_shoff.checked_add(sh_link * e_shentsize)?;
        let str_off = read_u64(str_base + 24)? as usize;
        let str_size = read_u64(str_base + 32)? as usize;
        let strtab = bytes.get(str_off..str_off.checked_add(str_size)?)?;

        let count = sh_size / sh_entsize;
        for idx in 0..count {
            let sym_off = sh_offset.checked_add(idx * sh_entsize)?;
            let st_name = read_u32(sym_off)? as usize;
            let st_value = read_u64(sym_off + 8)?;
            if st_value == 0 || st_name >= strtab.len() {
                continue;
            }
            let slice = &strtab[st_name..];
            let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            if &slice[..end] == target.as_bytes() {
                return Some(st_value);
            }
        }
    }
    None
}

// --- Minimal JNI call helpers ---

unsafe fn jni_clear_exc(env: *mut JNIEnv) -> bool {
    let check: unsafe extern "C" fn(*mut JNIEnv) -> jboolean =
        unsafe { std::mem::transmute(*(*env).add(JNI_EXCEPTION_CHECK)) };
    if unsafe { check(env) } != 0 {
        let clear: unsafe extern "C" fn(*mut JNIEnv) =
            unsafe { std::mem::transmute(*(*env).add(JNI_EXCEPTION_CLEAR)) };
        unsafe { clear(env) };
        true
    } else {
        false
    }
}

unsafe fn jni_find_class(env: *mut JNIEnv, name: &str) -> jclass {
    let Ok(c) = CString::new(name) else {
        return ptr::null_mut();
    };
    let f: unsafe extern "C" fn(*mut JNIEnv, *const c_char) -> jclass =
        unsafe { std::mem::transmute(*(*env).add(JNI_FIND_CLASS)) };
    let cls = unsafe { f(env, c.as_ptr()) };
    if unsafe { jni_clear_exc(env) } {
        return ptr::null_mut();
    }
    cls
}

unsafe fn jni_get_object_class(env: *mut JNIEnv, obj: jobject) -> jclass {
    let f: unsafe extern "C" fn(*mut JNIEnv, jobject) -> jclass =
        unsafe { std::mem::transmute(*(*env).add(JNI_GET_OBJECT_CLASS)) };
    let cls = unsafe { f(env, obj) };
    if unsafe { jni_clear_exc(env) } {
        return ptr::null_mut();
    }
    cls
}

unsafe fn jni_get_method_id(env: *mut JNIEnv, cls: jclass, name: &str, sig: &str) -> jmethodID {
    let (Ok(n), Ok(s)) = (CString::new(name), CString::new(sig)) else {
        return ptr::null_mut();
    };
    let f: unsafe extern "C" fn(*mut JNIEnv, jclass, *const c_char, *const c_char) -> jmethodID =
        unsafe { std::mem::transmute(*(*env).add(JNI_GET_METHOD_ID)) };
    let mid = unsafe { f(env, cls, n.as_ptr(), s.as_ptr()) };
    if unsafe { jni_clear_exc(env) } {
        return ptr::null_mut();
    }
    mid
}

unsafe fn jni_get_static_method_id(
    env: *mut JNIEnv,
    cls: jclass,
    name: &str,
    sig: &str,
) -> jmethodID {
    let (Ok(n), Ok(s)) = (CString::new(name), CString::new(sig)) else {
        return ptr::null_mut();
    };
    let f: unsafe extern "C" fn(*mut JNIEnv, jclass, *const c_char, *const c_char) -> jmethodID =
        unsafe { std::mem::transmute(*(*env).add(JNI_GET_STATIC_METHOD_ID)) };
    let mid = unsafe { f(env, cls, n.as_ptr(), s.as_ptr()) };
    if unsafe { jni_clear_exc(env) } {
        return ptr::null_mut();
    }
    mid
}

unsafe fn jni_call_static_obj(
    env: *mut JNIEnv,
    cls: jclass,
    mid: jmethodID,
    args: &[jvalue],
) -> jobject {
    let f: unsafe extern "C" fn(*mut JNIEnv, jclass, jmethodID, *const jvalue) -> jobject =
        unsafe { std::mem::transmute(*(*env).add(JNI_CALL_STATIC_OBJECT_METHOD_A)) };
    let res = unsafe { f(env, cls, mid, args.as_ptr()) };
    if unsafe { jni_clear_exc(env) } {
        return ptr::null_mut();
    }
    res
}

unsafe fn jni_call_static_int(
    env: *mut JNIEnv,
    cls: jclass,
    mid: jmethodID,
    args: &[jvalue],
) -> jint {
    let f: unsafe extern "C" fn(*mut JNIEnv, jclass, jmethodID, *const jvalue) -> jint =
        unsafe { std::mem::transmute(*(*env).add(JNI_CALL_STATIC_INT_METHOD_A)) };
    let res = unsafe { f(env, cls, mid, args.as_ptr()) };
    if unsafe { jni_clear_exc(env) } {
        return -1;
    }
    res
}

unsafe fn jni_get_field_id(env: *mut JNIEnv, cls: jclass, name: &str, sig: &str) -> jfieldID {
    let (Ok(n), Ok(s)) = (CString::new(name), CString::new(sig)) else {
        return ptr::null_mut();
    };
    let f: unsafe extern "C" fn(*mut JNIEnv, jclass, *const c_char, *const c_char) -> jfieldID =
        unsafe { std::mem::transmute(*(*env).add(JNI_GET_FIELD_ID)) };
    let fid = unsafe { f(env, cls, n.as_ptr(), s.as_ptr()) };
    if unsafe { jni_clear_exc(env) } {
        return ptr::null_mut();
    }
    fid
}

unsafe fn jni_get_obj_field(env: *mut JNIEnv, obj: jobject, fid: jfieldID) -> jobject {
    let f: unsafe extern "C" fn(*mut JNIEnv, jobject, jfieldID) -> jobject =
        unsafe { std::mem::transmute(*(*env).add(JNI_GET_OBJECT_FIELD)) };
    let val = unsafe { f(env, obj, fid) };
    if unsafe { jni_clear_exc(env) } {
        return ptr::null_mut();
    }
    val
}

unsafe fn jni_call_static_long(
    env: *mut JNIEnv,
    cls: jclass,
    mid: jmethodID,
    args: &[jvalue],
) -> jlong {
    let f: unsafe extern "C" fn(*mut JNIEnv, jclass, jmethodID, *const jvalue) -> jlong =
        unsafe { std::mem::transmute(*(*env).add(JNI_CALL_STATIC_LONG_METHOD_A)) };
    let res = unsafe { f(env, cls, mid, args.as_ptr()) };
    if unsafe { jni_clear_exc(env) } {
        return 0;
    }
    res
}

unsafe fn jni_call_static_void(
    env: *mut JNIEnv,
    cls: jclass,
    mid: jmethodID,
    args: &[jvalue],
) -> bool {
    let f: unsafe extern "C" fn(*mut JNIEnv, jclass, jmethodID, *const jvalue) =
        unsafe { std::mem::transmute(*(*env).add(JNI_CALL_STATIC_VOID_METHOD_A)) };
    unsafe { f(env, cls, mid, args.as_ptr()) };
    !unsafe { jni_clear_exc(env) }
}

unsafe fn jni_call_int(env: *mut JNIEnv, obj: jobject, mid: jmethodID, args: &[jvalue]) -> jint {
    let f: unsafe extern "C" fn(*mut JNIEnv, jobject, jmethodID, *const jvalue) -> jint =
        unsafe { std::mem::transmute(*(*env).add(JNI_CALL_INT_METHOD_A)) };
    let res = unsafe { f(env, obj, mid, args.as_ptr()) };
    if unsafe { jni_clear_exc(env) } {
        return -1;
    }
    res
}

unsafe fn jni_call_obj(env: *mut JNIEnv, obj: jobject, mid: jmethodID, args: &[jvalue]) -> jobject {
    let f: unsafe extern "C" fn(*mut JNIEnv, jobject, jmethodID, *const jvalue) -> jobject =
        unsafe { std::mem::transmute(*(*env).add(JNI_CALL_OBJECT_METHOD_A)) };
    let res = unsafe { f(env, obj, mid, args.as_ptr()) };
    if unsafe { jni_clear_exc(env) } {
        return ptr::null_mut();
    }
    res
}

unsafe fn jni_call_void(env: *mut JNIEnv, obj: jobject, mid: jmethodID, args: &[jvalue]) -> bool {
    let f: unsafe extern "C" fn(*mut JNIEnv, jobject, jmethodID, *const jvalue) =
        unsafe { std::mem::transmute(*(*env).add(JNI_CALL_VOID_METHOD_A)) };
    unsafe { f(env, obj, mid, args.as_ptr()) };
    !unsafe { jni_clear_exc(env) }
}

unsafe fn jni_new_string(env: *mut JNIEnv, s: &str) -> jstring {
    let Ok(c) = CString::new(s) else {
        return ptr::null_mut();
    };
    let f: unsafe extern "C" fn(*mut JNIEnv, *const c_char) -> jstring =
        unsafe { std::mem::transmute(*(*env).add(JNI_NEW_STRING_UTF)) };
    let out = unsafe { f(env, c.as_ptr()) };
    if unsafe { jni_clear_exc(env) } {
        return ptr::null_mut();
    }
    out
}

unsafe fn jni_new_global_ref(env: *mut JNIEnv, obj: jobject) -> jobject {
    let f: unsafe extern "C" fn(*mut JNIEnv, jobject) -> jobject =
        unsafe { std::mem::transmute(*(*env).add(JNI_NEW_GLOBAL_REF)) };
    unsafe { f(env, obj) }
}

unsafe fn jni_del_local_ref(env: *mut JNIEnv, obj: jobject) {
    if !obj.is_null() {
        let f: unsafe extern "C" fn(*mut JNIEnv, jobject) =
            unsafe { std::mem::transmute(*(*env).add(JNI_DELETE_LOCAL_REF)) };
        unsafe { f(env, obj) };
    }
}
