//! Android JNI bindings for `fans.itachi.meshharbor.core.NativeBridge` calling straight
//! into `MhMobileHandle`, backed by a `GlobalRef` callback wrapper for `NativeCallbacks`.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use jni::JNIEnv;
use jni::JavaVM;
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{JNI_FALSE, jboolean, jint, jlong, jstring};
use tracing::warn;

use crate::error::MobileError;
use crate::ffi::{
    MhMobileHandle, lookup_handle, parse_memory_profile, parse_mobile_os, register_handle,
    unregister_handle,
};
use crate::types::{SharedSocketProtector, SocketProtector};

/// Thread-safe JNI callback bridge wrapping `fans.itachi.meshharbor.core.NativeCallbacks`.
struct JniCallbacks {
    vm: JavaVM,
    obj: GlobalRef,
}

impl JniCallbacks {
    fn from_env(env: &JNIEnv<'_>, callbacks_obj: JObject<'_>) -> Result<Arc<Self>, String> {
        if callbacks_obj.is_null() {
            return Err("callbacks object is null".into());
        }
        let vm = env
            .get_java_vm()
            .map_err(|e| format!("get_java_vm failed: {e}"))?;
        let obj = env
            .new_global_ref(callbacks_obj)
            .map_err(|e| format!("new_global_ref failed: {e}"))?;
        Ok(Arc::new(Self { vm, obj }))
    }

    fn clear_exception(env: &mut JNIEnv<'_>) {
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
    }

    /// Fail-closed `NativeCallbacks.protectFd(I)Z` invocation.
    fn protect_fd(&self, fd: i32) -> bool {
        let Ok(mut env) = self.vm.attach_current_thread_as_daemon() else {
            return false;
        };
        let res: std::result::Result<bool, jni::errors::Error> = env.with_local_frame(8, |env| {
            let val =
                env.call_method(self.obj.as_obj(), "protectFd", "(I)Z", &[JValue::Int(fd)])?;
            val.z()
        });
        match res {
            Ok(protected) => {
                if env.exception_check().unwrap_or(false) {
                    Self::clear_exception(&mut env);
                    return false;
                }
                protected
            }
            Err(_) => {
                Self::clear_exception(&mut env);
                false
            }
        }
    }

    fn on_event(&self, event_json: String) {
        let Ok(mut env) = self.vm.attach_current_thread_as_daemon() else {
            return;
        };
        let res: std::result::Result<(), jni::errors::Error> = env.with_local_frame(8, |env| {
            let jstr = env.new_string(&event_json)?;
            let _ = env.call_method(
                self.obj.as_obj(),
                "onEvent",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&*jstr)],
            )?;
            Ok(())
        });
        if res.is_err() {
            Self::clear_exception(&mut env);
        }
    }

    #[cfg(feature = "rc-webrtc")]
    fn on_video_frame(&self, annexb: &[u8], pts_us: u64, is_keyframe: bool) {
        let Ok(mut env) = self.vm.attach_current_thread_as_daemon() else {
            return;
        };
        let res: std::result::Result<(), jni::errors::Error> = env.with_local_frame(8, |env| {
            let jbytes = env.byte_array_from_slice(annexb)?;
            let _ = env.call_method(
                self.obj.as_obj(),
                "onVideoFrame",
                "([BJZ)V",
                &[
                    JValue::Object(&*jbytes),
                    JValue::Long(pts_us as i64),
                    JValue::Bool(if is_keyframe { 1 } else { 0 }),
                ],
            )?;
            Ok(())
        });
        if res.is_err() {
            Self::clear_exception(&mut env);
        }
    }

    #[cfg(feature = "rc-webrtc")]
    fn on_remote_input(&self, input_json: String) {
        let Ok(mut env) = self.vm.attach_current_thread_as_daemon() else {
            return;
        };
        let res: std::result::Result<(), jni::errors::Error> = env.with_local_frame(8, |env| {
            let jstr = env.new_string(&input_json)?;
            let _ = env.call_method(
                self.obj.as_obj(),
                "onRemoteInput",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&*jstr)],
            )?;
            Ok(())
        });
        if res.is_err() {
            Self::clear_exception(&mut env);
        }
    }

    fn on_ssh_data(&self, session_id: &str, data: &[u8]) {
        let Ok(mut env) = self.vm.attach_current_thread_as_daemon() else {
            return;
        };
        let res: std::result::Result<(), jni::errors::Error> = env.with_local_frame(8, |env| {
            let jsid = env.new_string(session_id)?;
            let jbytes = env.byte_array_from_slice(data)?;
            let _ = env.call_method(
                self.obj.as_obj(),
                "onSshData",
                "(Ljava/lang/String;[B)V",
                &[JValue::Object(&*jsid), JValue::Object(&*jbytes)],
            )?;
            Ok(())
        });
        if res.is_err() {
            Self::clear_exception(&mut env);
        }
    }
}

struct JniSocketProtector(Arc<JniCallbacks>);

impl SocketProtector for JniSocketProtector {
    fn protect_fd(&self, fd: i32) -> bool {
        self.0.protect_fd(fd)
    }
}

fn handle_from_jlong(handle: jlong) -> Option<Arc<MhMobileHandle>> {
    if handle <= 0 {
        return None;
    }
    let id = usize::try_from(handle as u64).ok()?;
    lookup_handle(id)
}

fn read_jstring(env: &mut JNIEnv<'_>, s: &JString<'_>) -> Option<String> {
    if s.is_null() {
        return None;
    }
    env.get_string(s).ok().map(Into::into)
}

fn make_jstring(env: &JNIEnv<'_>, s: &str) -> jstring {
    match env.new_string(s) {
        Ok(js) => js.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

// ─── Pinned JNI entrypoints for `fans.itachi.meshharbor.core.NativeBridge` ──

/// 1. `NativeBridge.create(storageDir, osName, memoryProfile, callbacks): Long`
#[unsafe(no_mangle)]
pub extern "system" fn Java_fans_itachi_meshharbor_core_NativeBridge_create<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    storage_dir: JString<'local>,
    os_name: JString<'local>,
    memory_profile: JString<'local>,
    callbacks: JObject<'local>,
) -> jlong {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(dir) = read_jstring(&mut env, &storage_dir) else {
            return 0;
        };
        let Some(os_s) = read_jstring(&mut env, &os_name) else {
            return 0;
        };
        let Some(prof_s) = read_jstring(&mut env, &memory_profile) else {
            return 0;
        };
        let Ok(os) = parse_mobile_os(&os_s) else {
            return 0;
        };
        let Ok(profile) = parse_memory_profile(&prof_s) else {
            return 0;
        };

        let cb = match JniCallbacks::from_env(&env, callbacks) {
            Ok(c) => c,
            Err(e) => {
                warn!(%e, "JNI NativeBridge.create: invalid callbacks object");
                return 0;
            }
        };

        let protector: SharedSocketProtector = Arc::new(JniSocketProtector(Arc::clone(&cb)));
        let cb_event = Arc::clone(&cb);
        let event_fn: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |json: String| {
            cb_event.on_event(json);
        });

        match MhMobileHandle::new_with_rust_callbacks(&dir, os, profile, protector, event_fn) {
            Ok(handle) => {
                let cb_ssh = Arc::clone(&cb);
                handle.set_ssh_data_cb(Some(Arc::new(move |sid: &str, data: &[u8]| {
                    cb_ssh.on_ssh_data(sid, data);
                })));

                #[cfg(feature = "rc-webrtc")]
                {
                    let cb_vid = Arc::clone(&cb);
                    handle.set_rc_viewer_cb(Arc::new(
                        move |data: &[u8], pts_us: u64, key: bool| {
                            cb_vid.on_video_frame(data, pts_us, key);
                        },
                    ));
                    let cb_in = Arc::clone(&cb);
                    handle.set_rc_host_input_cb(Arc::new(move |json: String| {
                        cb_in.on_remote_input(json);
                    }));
                }

                register_handle(handle) as u64 as jlong
            }
            Err(e) => {
                warn!(%e, "JNI NativeBridge.create failed");
                0
            }
        }
    }))
    .unwrap_or(0)
}

/// 2. `NativeBridge.destroy(handle: Long)`
#[unsafe(no_mangle)]
pub extern "system" fn Java_fans_itachi_meshharbor_core_NativeBridge_destroy<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
) {
    if handle <= 0 {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Ok(id) = usize::try_from(handle as u64)
            && let Some(h) = unregister_handle(id)
        {
            h.shutdown();
            drop(h);
        }
    }));
}

/// 3. `NativeBridge.invokeJson(handle: Long, method: String, paramsJson: String): String`
#[unsafe(no_mangle)]
pub extern "system" fn Java_fans_itachi_meshharbor_core_NativeBridge_invokeJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    method: JString<'local>,
    params_json: JString<'local>,
) -> jstring {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = handle_from_jlong(handle) else {
            return make_jstring(
                &env,
                &MobileError::InvalidArgument("null handle".into())
                    .to_json_envelope()
                    .to_string(),
            );
        };
        let Some(m) = read_jstring(&mut env, &method) else {
            return make_jstring(
                &env,
                &MobileError::InvalidArgument("null method".into())
                    .to_json_envelope()
                    .to_string(),
            );
        };
        let params = read_jstring(&mut env, &params_json).unwrap_or_else(|| "{}".to_string());
        let reply = h.invoke_json(&m, &params);
        make_jstring(&env, &reply)
    }))
    .unwrap_or_else(|_| std::ptr::null_mut())
}

/// 4. `NativeBridge.vpnStartFd(handle: Long, tunFd: Int, mtu: Int, vpnConfigJson: String): Int`
#[unsafe(no_mangle)]
pub extern "system" fn Java_fans_itachi_meshharbor_core_NativeBridge_vpnStartFd<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    tun_fd: jint,
    mtu: jint,
    vpn_config_json: JString<'local>,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = handle_from_jlong(handle) else {
            return -1;
        };
        if !(0..=u16::MAX as i32).contains(&mtu) {
            return -1;
        }
        let cfg = read_jstring(&mut env, &vpn_config_json);
        match h.vpn_start_fd(tun_fd, mtu as u16, cfg.as_deref()) {
            Ok(()) => 0,
            Err(e) => {
                warn!(%e, "JNI vpnStartFd failed");
                -2
            }
        }
    }))
    .unwrap_or(-4)
}

/// 5. `NativeBridge.vpnStop(handle: Long): Int`
#[unsafe(no_mangle)]
pub extern "system" fn Java_fans_itachi_meshharbor_core_NativeBridge_vpnStop<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = handle_from_jlong(handle) else {
            return -1;
        };
        h.vpn_stop();
        0
    }))
    .unwrap_or(-4)
}

/// 6. `NativeBridge.vpnRebindNetwork(handle: Long, lowPower: Boolean): Int`
#[unsafe(no_mangle)]
pub extern "system" fn Java_fans_itachi_meshharbor_core_NativeBridge_vpnRebindNetwork<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    low_power: jboolean,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = handle_from_jlong(handle) else {
            return -1;
        };
        h.vpn_rebind_network(low_power != JNI_FALSE);
        0
    }))
    .unwrap_or(-4)
}

/// 7. `NativeBridge.sshWrite(handle: Long, sessionId: String, data: ByteArray): Int`
#[unsafe(no_mangle)]
pub extern "system" fn Java_fans_itachi_meshharbor_core_NativeBridge_sshWrite<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    session_id: JString<'local>,
    data: JByteArray<'local>,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = handle_from_jlong(handle) else {
            return -1;
        };
        let Some(sid) = read_jstring(&mut env, &session_id) else {
            return -1;
        };
        let Ok(bytes) = env.convert_byte_array(data) else {
            return -1;
        };
        match h.ssh_write(&sid, &bytes) {
            Ok(()) => 0,
            Err(_) => -2,
        }
    }))
    .unwrap_or(-4)
}

/// 8. `NativeBridge.sshResize(handle: Long, sessionId: String, cols: Int, rows: Int): Int`
#[unsafe(no_mangle)]
pub extern "system" fn Java_fans_itachi_meshharbor_core_NativeBridge_sshResize<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    session_id: JString<'local>,
    cols: jint,
    rows: jint,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = handle_from_jlong(handle) else {
            return -1;
        };
        let Some(sid) = read_jstring(&mut env, &session_id) else {
            return -1;
        };
        if !(1..=u16::MAX as i32).contains(&cols) || !(1..=u16::MAX as i32).contains(&rows) {
            return -1;
        }
        match h.ssh_resize(&sid, cols as u16, rows as u16) {
            Ok(()) => 0,
            Err(_) => -2,
        }
    }))
    .unwrap_or(-4)
}

/// 9. `NativeBridge.sshClose(handle: Long, sessionId: String): Int`
#[unsafe(no_mangle)]
pub extern "system" fn Java_fans_itachi_meshharbor_core_NativeBridge_sshClose<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    session_id: JString<'local>,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = handle_from_jlong(handle) else {
            return -1;
        };
        let Some(sid) = read_jstring(&mut env, &session_id) else {
            return -1;
        };
        match h.ssh_close(&sid) {
            Ok(()) => 0,
            Err(_) => -2,
        }
    }))
    .unwrap_or(-4)
}

/// 10. `NativeBridge.rcHostPushH264(handle: Long, annexB: ByteArray, ptsUs: Long, isKeyframe: Boolean): Int`
#[unsafe(no_mangle)]
pub extern "system" fn Java_fans_itachi_meshharbor_core_NativeBridge_rcHostPushH264<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    annex_b: JByteArray<'local>,
    pts_us: jlong,
    is_keyframe: jboolean,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = handle_from_jlong(handle) else {
            return -1;
        };
        let Ok(bytes) = env.convert_byte_array(annex_b) else {
            return -1;
        };
        let pts = u64::try_from(pts_us).unwrap_or(0);
        match h.rc_host_push_h264(&bytes, pts, is_keyframe != JNI_FALSE) {
            Ok(true) => 0,
            Ok(false) => -2,
            Err(MobileError::NotSupported(_)) => -3,
            Err(_) => -2,
        }
    }))
    .unwrap_or(-4)
}

/// 11. `NativeBridge.rcViewerAnnotate(handle: Long, annotateJson: String): Int`
#[unsafe(no_mangle)]
pub extern "system" fn Java_fans_itachi_meshharbor_core_NativeBridge_rcViewerAnnotate<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    annotate_json: JString<'local>,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = handle_from_jlong(handle) else {
            return -1;
        };
        let Some(raw) = read_jstring(&mut env, &annotate_json) else {
            return -1;
        };
        match h.rc_viewer_annotate(&raw) {
            Ok(()) => 0,
            Err(MobileError::NotSupported(_)) => -3,
            Err(_) => -2,
        }
    }))
    .unwrap_or(-4)
}

/// 12. `NativeBridge.rcViewerRequestKeyframe(handle: Long): Int`
#[unsafe(no_mangle)]
pub extern "system" fn Java_fans_itachi_meshharbor_core_NativeBridge_rcViewerRequestKeyframe<
    'local,
>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = handle_from_jlong(handle) else {
            return -1;
        };
        match h.rc_viewer_request_keyframe() {
            Ok(true) => 0,
            Ok(false) => -2,
            Err(MobileError::NotSupported(_)) => -3,
            Err(_) => -2,
        }
    }))
    .unwrap_or(-4)
}
