// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! macOS 14.2+ CoreAudio Process Tap (`AudioHardwareCreateProcessTap`)
//! capture backend for system audio.
//!
//! Probes OS version (`kern.osproductversion` >= 14.2) and dynamically resolves
//! CoreAudio, CoreFoundation, and Objective-C (`CATapDescription`) symbols at
//! runtime via `dlopen`/`dlsym` — so there are no static Xcode SDK link
//! requirements and macOS < 14.2 or missing TCC permissions fail cleanly with an
//! actionable [`AudioUnavailable`] reason instead of panicking or outputting
//! silence.

use crate::audio_source::{AudioUnavailable, AudioUnavailableCode};

/// Minimum macOS version that exposes `AudioHardwareCreateProcessTap`.
pub const MIN_MACOS_MAJOR: u32 = 14;
pub const MIN_MACOS_MINOR: u32 = 2;

/// Documented CoreAudio Objective-C selector for `CATapDescription.privateTap` (`setter=setPrivate:`).
pub const TAP_DESCRIPTION_SET_PRIVATE_SELECTOR: &str = "setPrivate:";
/// Documented CoreAudio `kAudioAggregateDeviceTapListKey`.
pub const AGGREGATE_DEVICE_TAP_LIST_KEY: &str = "taps";
/// Documented CoreAudio `kAudioAggregateDeviceTapAutoStartKey`.
pub const AGGREGATE_DEVICE_TAP_AUTO_START_KEY: &str = "tapautostart";

/// FourCC constants used in CoreAudio `OSStatus` codes.
const FOURCC_NOPE: i32 = i32::from_be_bytes(*b"nope");
const FOURCC_PERM: i32 = i32::from_be_bytes(*b"perm");
const FOURCC_UNOP: i32 = i32::from_be_bytes(*b"unop");
const PARAM_ERR: i32 = -50;
const ERR_SEC_AUTH_FAILED: i32 = -25293;

/// Parse `kern.osproductversion` (e.g. `"14.2"`, `"14.2.1"`, `"15.1"`) into
/// `(major, minor, patch)`.
pub fn parse_macos_version(raw: &str) -> Option<(u32, u32, u32)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    Some((major, minor, patch))
}

/// Returns `true` when `(major, minor)` meets macOS 14.2+.
pub const fn supports_process_tap_version(major: u32, minor: u32) -> bool {
    major > MIN_MACOS_MAJOR || (major == MIN_MACOS_MAJOR && minor >= MIN_MACOS_MINOR)
}

/// Format an `OSStatus` into human-readable detail (with printable FourCC if
/// all 4 bytes are ASCII).
pub fn format_osstatus(status: i32) -> String {
    let bytes = status.to_be_bytes();
    if bytes.iter().all(|b| b.is_ascii_graphic()) {
        let fourcc = std::str::from_utf8(&bytes).unwrap_or("????");
        format!("'{fourcc}' ({status})")
    } else {
        format!("{status}")
    }
}

/// Translate a CoreAudio `OSStatus` failure into [`AudioUnavailable`].
pub fn map_coreaudio_tap_error(status: i32, stage: &str) -> AudioUnavailable {
    let code_str = format_osstatus(status);
    match status {
        FOURCC_UNOP => AudioUnavailable::new(
            AudioUnavailableCode::NotSupported,
            format!("macOS CoreAudio process tap unsupported at {stage}: OSStatus {code_str}"),
        ),
        FOURCC_NOPE | FOURCC_PERM | ERR_SEC_AUTH_FAILED | PARAM_ERR => AudioUnavailable::new(
            AudioUnavailableCode::BackendError,
            format!(
                "macOS Screen & System Audio Recording permission denied or CoreAudio tap rejected at {stage}: OSStatus {code_str}"
            ),
        ),
        _ => AudioUnavailable::new(
            AudioUnavailableCode::BackendError,
            format!("CoreAudio process tap failed at {stage}: OSStatus {code_str}"),
        ),
    }
}

/// Probe runtime availability of macOS 14.2+ CoreAudio Process Tap capture.
#[cfg(target_os = "macos")]
pub fn is_supported() -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(|| mac_impl::probe_supported())
}

/// Always `false` on non-macOS targets.
#[cfg(not(target_os = "macos"))]
pub fn is_supported() -> bool {
    false
}

/// Open the macOS 14.2+ CoreAudio Process Tap capture pipeline.
#[cfg(target_os = "macos")]
pub fn open() -> Result<Box<dyn super::AudioCapture>, AudioUnavailable> {
    mac_impl::CoreAudioTapCapture::open().map(|c| Box::new(c) as Box<dyn super::AudioCapture>)
}

#[cfg(target_os = "macos")]
mod mac_impl {
    use super::*;
    use crate::audio::{AudioCapture, AudioFrame, AudioRing};
    use anyhow::{anyhow, Result};
    use async_trait::async_trait;
    use std::ffi::{c_char, c_void, CStr, CString};
    use std::ptr::{null, null_mut};
    use std::sync::Arc;

    const CHANNEL_DEPTH: usize = 64;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL: u32 = u32::from_be_bytes(*b"glob");
    const K_AUDIO_TAP_PROPERTY_FORMAT: u32 = u32::from_be_bytes(*b"tfmt");
    const K_AUDIO_DEVICE_PROPERTY_STREAM_FORMAT: u32 = u32::from_be_bytes(*b"sfmt");
    const K_AUDIO_FORMAT_FLAG_IS_FLOAT: u32 = 1 << 0;
    const K_AUDIO_FORMAT_FLAG_IS_NON_INTERLEAVED: u32 = 1 << 5;

    type AudioObjectID = u32;
    type OSStatus = i32;
    type AudioDeviceIOProcID = *mut c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AudioObjectPropertyAddress {
        m_selector: u32,
        m_scope: u32,
        m_element: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct AudioStreamBasicDescription {
        m_sample_rate: f64,
        m_format_id: u32,
        m_format_flags: u32,
        m_bytes_per_packet: u32,
        m_frames_per_packet: u32,
        m_bytes_per_frame: u32,
        m_channels_per_frame: u32,
        m_bits_per_channel: u32,
        m_reserved: u32,
    }

    #[repr(C)]
    struct AudioBuffer {
        m_number_channels: u32,
        m_data_byte_size: u32,
        m_data: *mut c_void,
    }

    #[repr(C)]
    struct AudioBufferList {
        m_number_buffers: u32,
        m_buffers: [AudioBuffer; 1],
    }

    #[derive(Clone, Copy)]
    struct StreamFormat {
        sample_rate: u32,
        channels: u16,
        is_float: bool,
        is_non_interleaved: bool,
        bits_per_channel: u32,
    }

    impl Default for StreamFormat {
        fn default() -> Self {
            Self {
                sample_rate: 48_000,
                channels: 2,
                is_float: true,
                is_non_interleaved: false,
                bits_per_channel: 32,
            }
        }
    }

    struct CallbackContext {
        ring: Arc<AudioRing>,
        format: StreamFormat,
    }

    type AudioHardwareCreateProcessTapFn =
        unsafe extern "C" fn(description: *mut c_void, out_tap: *mut AudioObjectID) -> OSStatus;
    type AudioHardwareDestroyProcessTapFn =
        unsafe extern "C" fn(in_tap: AudioObjectID) -> OSStatus;
    type AudioHardwareCreateAggregateDeviceFn = unsafe extern "C" fn(
        description: *const c_void,
        out_device: *mut AudioObjectID,
    ) -> OSStatus;
    type AudioHardwareDestroyAggregateDeviceFn =
        unsafe extern "C" fn(in_device: AudioObjectID) -> OSStatus;
    type AudioDeviceIOProc = unsafe extern "C" fn(
        in_device: AudioObjectID,
        in_now: *const c_void,
        in_input_data: *const AudioBufferList,
        in_input_time: *const c_void,
        out_output_data: *mut AudioBufferList,
        in_output_time: *const c_void,
        in_client_data: *mut c_void,
    ) -> OSStatus;
    type AudioDeviceCreateIOProcIDFn = unsafe extern "C" fn(
        in_device: AudioObjectID,
        in_proc: AudioDeviceIOProc,
        in_client_data: *mut c_void,
        out_io_proc_id: *mut AudioDeviceIOProcID,
    ) -> OSStatus;
    type AudioDeviceDestroyIOProcIDFn =
        unsafe extern "C" fn(in_device: AudioObjectID, in_io_proc_id: AudioDeviceIOProcID) -> OSStatus;
    type AudioDeviceStartFn =
        unsafe extern "C" fn(in_device: AudioObjectID, in_proc_id: AudioDeviceIOProcID) -> OSStatus;
    type AudioDeviceStopFn =
        unsafe extern "C" fn(in_device: AudioObjectID, in_proc_id: AudioDeviceIOProcID) -> OSStatus;
    type AudioObjectGetPropertyDataFn = unsafe extern "C" fn(
        in_object_id: AudioObjectID,
        in_address: *const AudioObjectPropertyAddress,
        in_qualifier_data_size: u32,
        in_qualifier_data: *const c_void,
        io_data_size: *mut u32,
        out_data: *mut c_void,
    ) -> OSStatus;

    type CFStringCreateWithCStringFn =
        unsafe extern "C" fn(alloc: *const c_void, c_str: *const c_char, encoding: u32) -> *const c_void;
    type CFDictionaryCreateFn = unsafe extern "C" fn(
        alloc: *const c_void,
        keys: *const *const c_void,
        values: *const *const c_void,
        num_values: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> *const c_void;
    type CFArrayCreateFn = unsafe extern "C" fn(
        alloc: *const c_void,
        values: *const *const c_void,
        num_values: isize,
        callbacks: *const c_void,
    ) -> *const c_void;
    type CFReleaseFn = unsafe extern "C" fn(cf: *const c_void);

    struct CoreAudioSymbols {
        ca_handle: *mut c_void,
        cf_handle: *mut c_void,
        objc_handle: *mut c_void,
        create_process_tap: AudioHardwareCreateProcessTapFn,
        destroy_process_tap: AudioHardwareDestroyProcessTapFn,
        create_agg_device: AudioHardwareCreateAggregateDeviceFn,
        destroy_agg_device: AudioHardwareDestroyAggregateDeviceFn,
        create_io_proc: AudioDeviceCreateIOProcIDFn,
        destroy_io_proc: AudioDeviceDestroyIOProcIDFn,
        device_start: AudioDeviceStartFn,
        device_stop: AudioDeviceStopFn,
        get_prop_data: AudioObjectGetPropertyDataFn,
        cf_string_with_cstr: CFStringCreateWithCStringFn,
        cf_dict_create: CFDictionaryCreateFn,
        cf_array_create: CFArrayCreateFn,
        cf_release: CFReleaseFn,
        cf_type_dict_key_cbs: *const c_void,
        cf_type_dict_val_cbs: *const c_void,
        cf_type_array_cbs: *const c_void,
        cf_bool_true: *const c_void,
        objc_get_class: unsafe extern "C" fn(*const c_char) -> *mut c_void,
        sel_register_name: unsafe extern "C" fn(*const c_char) -> *const c_void,
        objc_msg_send: *const c_void,
    }

    impl Drop for CoreAudioSymbols {
        fn drop(&mut self) {
            unsafe {
                if !self.ca_handle.is_null() {
                    libc::dlclose(self.ca_handle);
                }
                if !self.cf_handle.is_null() {
                    libc::dlclose(self.cf_handle);
                }
                if !self.objc_handle.is_null() {
                    libc::dlclose(self.objc_handle);
                }
            }
        }
    }

    unsafe fn dlsym_ptr(handle: *mut c_void, name: &CStr) -> Option<*mut c_void> {
        let p = unsafe { libc::dlsym(handle, name.as_ptr()) };
        if p.is_null() {
            None
        } else {
            Some(p)
        }
    }

    pub(super) fn probe_supported() -> bool {
        let Some((major, minor, _)) = query_macos_version() else {
            return false;
        };
        if !supports_process_tap_version(major, minor) {
            return false;
        }
        unsafe { CoreAudioSymbols::load().is_ok() }
    }

    fn query_macos_version() -> Option<(u32, u32, u32)> {
        let name = CString::new("kern.osproductversion").ok()?;
        let mut buf = [0u8; 64];
        let mut len: libc::size_t = buf.len() - 1;
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                buf.as_mut_ptr().cast::<c_void>(),
                &mut len,
                null_mut(),
                0,
            )
        };
        if rc != 0 || len == 0 {
            return None;
        }
        let actual = buf[..len].iter().position(|&b| b == 0).unwrap_or(len);
        let s = std::str::from_utf8(&buf[..actual]).ok()?;
        parse_macos_version(s)
    }

    impl CoreAudioSymbols {
        unsafe fn load() -> Result<Self, AudioUnavailable> {
            let ca_path =
                c"/System/Library/Frameworks/CoreAudio.framework/CoreAudio";
            let cf_path =
                c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
            let objc_path = c"/usr/lib/libobjc.A.dylib";

            let ca_handle = unsafe { libc::dlopen(ca_path.as_ptr(), libc::RTLD_LAZY) };
            let cf_handle = unsafe { libc::dlopen(cf_path.as_ptr(), libc::RTLD_LAZY) };
            let objc_handle = unsafe { libc::dlopen(objc_path.as_ptr(), libc::RTLD_LAZY) };

            if ca_handle.is_null() || cf_handle.is_null() || objc_handle.is_null() {
                if !ca_handle.is_null() {
                    unsafe { libc::dlclose(ca_handle) };
                }
                if !cf_handle.is_null() {
                    unsafe { libc::dlclose(cf_handle) };
                }
                if !objc_handle.is_null() {
                    unsafe { libc::dlclose(objc_handle) };
                }
                return Err(AudioUnavailable::new(
                    AudioUnavailableCode::NotSupported,
                    "CoreAudio / CoreFoundation dynamic frameworks unavailable",
                ));
            }

            let res = (|| -> Option<Self> {
                let create_process_tap: AudioHardwareCreateProcessTapFn = std::mem::transmute(
                    unsafe { dlsym_ptr(ca_handle, c"AudioHardwareCreateProcessTap")? },
                );
                let destroy_process_tap: AudioHardwareDestroyProcessTapFn = std::mem::transmute(
                    unsafe { dlsym_ptr(ca_handle, c"AudioHardwareDestroyProcessTap")? },
                );
                let create_agg_device: AudioHardwareCreateAggregateDeviceFn = std::mem::transmute(
                    unsafe { dlsym_ptr(ca_handle, c"AudioHardwareCreateAggregateDevice")? },
                );
                let destroy_agg_device: AudioHardwareDestroyAggregateDeviceFn = std::mem::transmute(
                    unsafe { dlsym_ptr(ca_handle, c"AudioHardwareDestroyAggregateDevice")? },
                );
                let create_io_proc: AudioDeviceCreateIOProcIDFn = std::mem::transmute(
                    unsafe { dlsym_ptr(ca_handle, c"AudioDeviceCreateIOProcID")? },
                );
                let destroy_io_proc: AudioDeviceDestroyIOProcIDFn = std::mem::transmute(
                    unsafe { dlsym_ptr(ca_handle, c"AudioDeviceDestroyIOProcID")? },
                );
                let device_start: AudioDeviceStartFn =
                    std::mem::transmute(unsafe { dlsym_ptr(ca_handle, c"AudioDeviceStart")? });
                let device_stop: AudioDeviceStopFn =
                    std::mem::transmute(unsafe { dlsym_ptr(ca_handle, c"AudioDeviceStop")? });
                let get_prop_data: AudioObjectGetPropertyDataFn = std::mem::transmute(
                    unsafe { dlsym_ptr(ca_handle, c"AudioObjectGetPropertyData")? },
                );

                let cf_string_with_cstr: CFStringCreateWithCStringFn = std::mem::transmute(
                    unsafe { dlsym_ptr(cf_handle, c"CFStringCreateWithCString")? },
                );
                let cf_dict_create: CFDictionaryCreateFn =
                    std::mem::transmute(unsafe { dlsym_ptr(cf_handle, c"CFDictionaryCreate")? });
                let cf_array_create: CFArrayCreateFn =
                    std::mem::transmute(unsafe { dlsym_ptr(cf_handle, c"CFArrayCreate")? });
                let cf_release: CFReleaseFn =
                    std::mem::transmute(unsafe { dlsym_ptr(cf_handle, c"CFRelease")? });
                let cf_type_dict_key_cbs =
                    unsafe { dlsym_ptr(cf_handle, c"kCFTypeDictionaryKeyCallBacks")? }
                        .cast_const();
                let cf_type_dict_val_cbs =
                    unsafe { dlsym_ptr(cf_handle, c"kCFTypeDictionaryValueCallBacks")? }
                        .cast_const();
                let cf_type_array_cbs =
                    unsafe { dlsym_ptr(cf_handle, c"kCFTypeArrayCallBacks")? }.cast_const();
                let cf_bool_true_ptr =
                    unsafe { dlsym_ptr(cf_handle, c"kCFBooleanTrue")? } as *const *const c_void;
                let cf_bool_true = unsafe { *cf_bool_true_ptr };

                let objc_get_class =
                    std::mem::transmute(unsafe { dlsym_ptr(objc_handle, c"objc_getClass")? });
                let sel_register_name =
                    std::mem::transmute(unsafe { dlsym_ptr(objc_handle, c"sel_registerName")? });
                let objc_msg_send =
                    unsafe { dlsym_ptr(objc_handle, c"objc_msgSend")? }.cast_const();

                Some(Self {
                    ca_handle,
                    cf_handle,
                    objc_handle,
                    create_process_tap,
                    destroy_process_tap,
                    create_agg_device,
                    destroy_agg_device,
                    create_io_proc,
                    destroy_io_proc,
                    device_start,
                    device_stop,
                    get_prop_data,
                    cf_string_with_cstr,
                    cf_dict_create,
                    cf_array_create,
                    cf_release,
                    cf_type_dict_key_cbs,
                    cf_type_dict_val_cbs,
                    cf_type_array_cbs,
                    cf_bool_true,
                    objc_get_class,
                    sel_register_name,
                    objc_msg_send,
                })
            })();

            match res {
                Some(syms) => Ok(syms),
                None => {
                    unsafe {
                        libc::dlclose(ca_handle);
                        libc::dlclose(cf_handle);
                        libc::dlclose(objc_handle);
                    }
                    Err(AudioUnavailable::new(
                        AudioUnavailableCode::NotSupported,
                        "CoreAudio AudioHardwareCreateProcessTap symbol missing (requires macOS 14.2+)",
                    ))
                }
            }
        }

        unsafe fn cf_str(&self, s: &CStr) -> *const c_void {
            unsafe { (self.cf_string_with_cstr)(null(), s.as_ptr(), K_CF_STRING_ENCODING_UTF8) }
        }
    }

    pub(super) struct CoreAudioTapCapture {
        syms: CoreAudioSymbols,
        tap_id: AudioObjectID,
        agg_device_id: AudioObjectID,
        io_proc_id: AudioDeviceIOProcID,
        ctx_ptr: *mut CallbackContext,
        ring: Arc<AudioRing>,
    }

    // CoreAudio ObjectIDs / IOProcID are process-global tokens torn down cleanly on Drop.
    unsafe impl Send for CoreAudioTapCapture {}

    impl CoreAudioTapCapture {
        pub(super) fn open() -> Result<Self, AudioUnavailable> {
            match query_macos_version() {
                Some((maj, min, patch)) if !supports_process_tap_version(maj, min) => {
                    return Err(AudioUnavailable::new(
                        AudioUnavailableCode::NotSupported,
                        format!(
                            "macOS {maj}.{min}.{patch} does not support CoreAudio Process Tap (requires macOS 14.2+)"
                        ),
                    ));
                }
                _ => {}
            }

            let syms = unsafe { CoreAudioSymbols::load()? };

            unsafe {
                let catap_cls = (syms.objc_get_class)(c"CATapDescription".as_ptr());
                let nsarray_cls = (syms.objc_get_class)(c"NSArray".as_ptr());
                if catap_cls.is_null() || nsarray_cls.is_null() {
                    return Err(AudioUnavailable::new(
                        AudioUnavailableCode::NotSupported,
                        "CoreAudio CATapDescription class missing (requires macOS 14.2+)",
                    ));
                }

                let msg0: unsafe extern "C" fn(*mut c_void, *const c_void) -> *mut c_void =
                    std::mem::transmute(syms.objc_msg_send);
                let msg1_obj: unsafe extern "C" fn(
                    *mut c_void,
                    *const c_void,
                    *mut c_void,
                ) -> *mut c_void = std::mem::transmute(syms.objc_msg_send);
                let msg1_i64: unsafe extern "C" fn(*mut c_void, *const c_void, i64) =
                    std::mem::transmute(syms.objc_msg_send);
                let msg1_bool: unsafe extern "C" fn(*mut c_void, *const c_void, u8) =
                    std::mem::transmute(syms.objc_msg_send);
                let msg_void: unsafe extern "C" fn(*mut c_void, *const c_void) =
                    std::mem::transmute(syms.objc_msg_send);
                let msg_cstr: unsafe extern "C" fn(*mut c_void, *const c_void) -> *const c_char =
                    std::mem::transmute(syms.objc_msg_send);

                let sel_alloc = (syms.sel_register_name)(c"alloc".as_ptr());
                let sel_array = (syms.sel_register_name)(c"array".as_ptr());
                let sel_init_global = (syms.sel_register_name)(
                    c"initStereoGlobalTapButExcludeProcesses:".as_ptr(),
                );
                let sel_set_mute = (syms.sel_register_name)(c"setMuteBehavior:".as_ptr());
                let sel_set_priv = (syms.sel_register_name)(c"setPrivate:".as_ptr());
                let sel_uuid = (syms.sel_register_name)(c"UUID".as_ptr());
                let sel_uuid_str = (syms.sel_register_name)(c"UUIDString".as_ptr());
                let sel_utf8 = (syms.sel_register_name)(c"UTF8String".as_ptr());
                let sel_release = (syms.sel_register_name)(c"release".as_ptr());

                let empty_arr = msg0(nsarray_cls, sel_array);
                let raw_tap = msg0(catap_cls, sel_alloc);
                let tap_desc = msg1_obj(raw_tap, sel_init_global, empty_arr);
                if tap_desc.is_null() {
                    return Err(AudioUnavailable::new(
                        AudioUnavailableCode::NotSupported,
                        "CATapDescription initStereoGlobalTapButExcludeProcesses returned nil",
                    ));
                }
                msg1_i64(tap_desc, sel_set_mute, 0); // CATapUnmuted
                msg1_bool(tap_desc, sel_set_priv, 1);

                let mut tap_id: AudioObjectID = 0;
                let st_tap = (syms.create_process_tap)(tap_desc, &mut tap_id);
                if st_tap != 0 || tap_id == 0 {
                    msg_void(tap_desc, sel_release);
                    return Err(map_coreaudio_tap_error(
                        st_tap,
                        "AudioHardwareCreateProcessTap",
                    ));
                }

                let uuid_obj = msg0(tap_desc, sel_uuid);
                let uuid_nsstr = msg0(uuid_obj, sel_uuid_str);
                let uuid_cptr = msg_cstr(uuid_nsstr, sel_utf8);
                let tap_uuid = if uuid_cptr.is_null() {
                    CString::new("meshharbor-tap").unwrap()
                } else {
                    CStr::from_ptr(uuid_cptr).to_owned()
                };
                msg_void(tap_desc, sel_release);

                let cf_tap_uid = syms.cf_str(&tap_uuid);
                let cf_key_uid = syms.cf_str(c"uid");
                let cf_key_name = syms.cf_str(c"name");
                let cf_key_priv = syms.cf_str(c"private");
                let cf_key_drift = syms.cf_str(c"drift");
                let cf_key_tap_list = syms.cf_str(c"taps");
                let cf_key_tap_auto = syms.cf_str(c"tapautostart");
                let agg_uid_str =
                    CString::new(format!("io.meshharbor.tap.{}", std::process::id())).unwrap();
                let cf_agg_uid = syms.cf_str(&agg_uid_str);
                let cf_agg_name = syms.cf_str(c"MeshHarbor System Audio");

                let sub_keys = [cf_key_uid, cf_key_drift];
                let sub_vals = [cf_tap_uid, syms.cf_bool_true];
                let sub_tap_dict = (syms.cf_dict_create)(
                    null(),
                    sub_keys.as_ptr(),
                    sub_vals.as_ptr(),
                    2,
                    syms.cf_type_dict_key_cbs,
                    syms.cf_type_dict_val_cbs,
                );
                let tap_arr_vals = [sub_tap_dict];
                let tap_arr = (syms.cf_array_create)(
                    null(),
                    tap_arr_vals.as_ptr(),
                    1,
                    syms.cf_type_array_cbs,
                );
                let agg_keys = [
                    cf_key_name,
                    cf_key_uid,
                    cf_key_priv,
                    cf_key_tap_list,
                    cf_key_tap_auto,
                ];
                let agg_vals = [
                    cf_agg_name,
                    cf_agg_uid,
                    syms.cf_bool_true,
                    tap_arr,
                    syms.cf_bool_true,
                ];
                let agg_dict = (syms.cf_dict_create)(
                    null(),
                    agg_keys.as_ptr(),
                    agg_vals.as_ptr(),
                    5,
                    syms.cf_type_dict_key_cbs,
                    syms.cf_type_dict_val_cbs,
                );

                let mut agg_device_id: AudioObjectID = 0;
                let st_agg = (syms.create_agg_device)(agg_dict, &mut agg_device_id);

                for cf in [
                    agg_dict,
                    tap_arr,
                    sub_tap_dict,
                    cf_tap_uid,
                    cf_agg_uid,
                    cf_agg_name,
                    cf_key_uid,
                    cf_key_name,
                    cf_key_priv,
                    cf_key_drift,
                    cf_key_tap_list,
                    cf_key_tap_auto,
                ] {
                    if !cf.is_null() {
                        (syms.cf_release)(cf);
                    }
                }

                if st_agg != 0 || agg_device_id == 0 {
                    (syms.destroy_process_tap)(tap_id);
                    return Err(map_coreaudio_tap_error(
                        st_agg,
                        "AudioHardwareCreateAggregateDevice",
                    ));
                }

                let format = query_stream_format(&syms, tap_id, agg_device_id);
                let ring = Arc::new(AudioRing::new(CHANNEL_DEPTH));
                let ctx_ptr = Box::into_raw(Box::new(CallbackContext {
                    ring: Arc::clone(&ring),
                    format,
                }));

                let mut io_proc_id: AudioDeviceIOProcID = null_mut();
                let st_io = (syms.create_io_proc)(
                    agg_device_id,
                    tap_io_proc,
                    ctx_ptr.cast::<c_void>(),
                    &mut io_proc_id,
                );
                if st_io != 0 || io_proc_id.is_null() {
                    drop(Box::from_raw(ctx_ptr));
                    (syms.destroy_agg_device)(agg_device_id);
                    (syms.destroy_process_tap)(tap_id);
                    return Err(map_coreaudio_tap_error(st_io, "AudioDeviceCreateIOProcID"));
                }

                let st_start = (syms.device_start)(agg_device_id, io_proc_id);
                if st_start != 0 {
                    (syms.destroy_io_proc)(agg_device_id, io_proc_id);
                    drop(Box::from_raw(ctx_ptr));
                    (syms.destroy_agg_device)(agg_device_id);
                    (syms.destroy_process_tap)(tap_id);
                    return Err(map_coreaudio_tap_error(st_start, "AudioDeviceStart"));
                }

                tracing::info!(
                    tap_id,
                    agg_device_id,
                    sample_rate = format.sample_rate,
                    channels = format.channels,
                    "audio: opened macOS CoreAudio Process Tap"
                );
                Ok(Self {
                    syms,
                    tap_id,
                    agg_device_id,
                    io_proc_id,
                    ctx_ptr,
                    ring,
                })
            }
        }
    }

    unsafe fn query_stream_format(
        syms: &CoreAudioSymbols,
        tap_id: AudioObjectID,
        agg_device_id: AudioObjectID,
    ) -> StreamFormat {
        let mut asbd = AudioStreamBasicDescription::default();
        let mut size = std::mem::size_of::<AudioStreamBasicDescription>() as u32;
        let tap_addr = AudioObjectPropertyAddress {
            m_selector: K_AUDIO_TAP_PROPERTY_FORMAT,
            m_scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
            m_element: 0,
        };
        let mut ok = unsafe {
            (syms.get_prop_data)(
                tap_id,
                &tap_addr,
                0,
                null(),
                &mut size,
                (&mut asbd as *mut AudioStreamBasicDescription).cast::<c_void>(),
            )
        } == 0;
        if !ok {
            size = std::mem::size_of::<AudioStreamBasicDescription>() as u32;
            let dev_addr = AudioObjectPropertyAddress {
                m_selector: K_AUDIO_DEVICE_PROPERTY_STREAM_FORMAT,
                m_scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
                m_element: 0,
            };
            ok = unsafe {
                (syms.get_prop_data)(
                    agg_device_id,
                    &dev_addr,
                    0,
                    null(),
                    &mut size,
                    (&mut asbd as *mut AudioStreamBasicDescription).cast::<c_void>(),
                )
            } == 0;
        }
        if !ok || asbd.m_sample_rate <= 0.0 || asbd.m_channels_per_frame == 0 {
            return StreamFormat::default();
        }
        StreamFormat {
            sample_rate: asbd.m_sample_rate.round().clamp(8_000.0, 384_000.0) as u32,
            channels: (asbd.m_channels_per_frame as u16).max(1),
            is_float: (asbd.m_format_flags & K_AUDIO_FORMAT_FLAG_IS_FLOAT) != 0,
            is_non_interleaved: (asbd.m_format_flags & K_AUDIO_FORMAT_FLAG_IS_NON_INTERLEAVED) != 0,
            bits_per_channel: asbd.m_bits_per_channel,
        }
    }

    unsafe extern "C" fn tap_io_proc(
        _in_device: AudioObjectID,
        _in_now: *const c_void,
        in_input_data: *const AudioBufferList,
        _in_input_time: *const c_void,
        _out_output_data: *mut AudioBufferList,
        _in_output_time: *const c_void,
        in_client_data: *mut c_void,
    ) -> OSStatus {
        if in_input_data.is_null() || in_client_data.is_null() {
            return 0;
        }
        let ctx = unsafe { &*(in_client_data as *const CallbackContext) };
        let abl = unsafe { &*in_input_data };
        if abl.m_number_buffers == 0 {
            return 0;
        }
        let buffers = unsafe {
            std::slice::from_raw_parts(abl.m_buffers.as_ptr(), abl.m_number_buffers as usize)
        };

        if ctx.format.is_float && ctx.format.bits_per_channel == 32 {
            let samples: Vec<i16> = if ctx.format.is_non_interleaved && buffers.len() >= 2 {
                let n0 = (buffers[0].m_data_byte_size as usize) / 4;
                let n1 = (buffers[1].m_data_byte_size as usize) / 4;
                let n = n0.min(n1);
                if n == 0 || buffers[0].m_data.is_null() || buffers[1].m_data.is_null() {
                    return 0;
                }
                let ch0 = unsafe { std::slice::from_raw_parts(buffers[0].m_data as *const f32, n) };
                let ch1 = unsafe { std::slice::from_raw_parts(buffers[1].m_data as *const f32, n) };
                let mut out = Vec::with_capacity(n * 2);
                for i in 0..n {
                    out.push((ch0[i].clamp(-1.0, 1.0) * i16::MAX as f32) as i16);
                    out.push((ch1[i].clamp(-1.0, 1.0) * i16::MAX as f32) as i16);
                }
                out
            } else {
                let buf = &buffers[0];
                let count = (buf.m_data_byte_size as usize) / 4;
                if count == 0 || buf.m_data.is_null() {
                    return 0;
                }
                let src = unsafe { std::slice::from_raw_parts(buf.m_data as *const f32, count) };
                src.iter()
                    .map(|&s| (s.clamp(-1.0, 1.0) * i16::MAX as f32) as i16)
                    .collect()
            };
            if !samples.is_empty() {
                let channels = if ctx.format.is_non_interleaved && buffers.len() >= 2 {
                    2
                } else {
                    (buffers[0].m_number_channels as u16).max(ctx.format.channels)
                };
                ctx.ring.push_drop_oldest(AudioFrame {
                    samples,
                    channels,
                    sample_rate: ctx.format.sample_rate,
                });
            }
        } else if !ctx.format.is_float && ctx.format.bits_per_channel == 16 {
            let buf = &buffers[0];
            let count = (buf.m_data_byte_size as usize) / 2;
            if count > 0 && !buf.m_data.is_null() {
                let samples =
                    unsafe { std::slice::from_raw_parts(buf.m_data as *const i16, count) }.to_vec();
                ctx.ring.push_drop_oldest(AudioFrame {
                    samples,
                    channels: (buf.m_number_channels as u16).max(ctx.format.channels),
                    sample_rate: ctx.format.sample_rate,
                });
            }
        }
        0
    }

    impl Drop for CoreAudioTapCapture {
        fn drop(&mut self) {
            self.ring.close();
            unsafe {
                (self.syms.device_stop)(self.agg_device_id, self.io_proc_id);
                (self.syms.destroy_io_proc)(self.agg_device_id, self.io_proc_id);
                (self.syms.destroy_agg_device)(self.agg_device_id);
                (self.syms.destroy_process_tap)(self.tap_id);
                drop(Box::from_raw(self.ctx_ptr));
            }
        }
    }

    #[async_trait]
    impl AudioCapture for CoreAudioTapCapture {
        async fn next_frame(&mut self) -> Result<Option<AudioFrame>> {
            self.ring.pop().await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_version_parsing_and_14_2_gate() {
        assert_eq!(parse_macos_version("14.2"), Some((14, 2, 0)));
        assert_eq!(parse_macos_version("14.2.1\n"), Some((14, 2, 1)));
        assert_eq!(parse_macos_version("15.0"), Some((15, 0, 0)));
        assert_eq!(parse_macos_version(""), None);

        assert!(!supports_process_tap_version(13, 6));
        assert!(!supports_process_tap_version(14, 1));
        assert!(supports_process_tap_version(14, 2));
        assert!(supports_process_tap_version(15, 0));
    }

    #[test]
    fn coreaudio_osstatus_maps_cleanly_to_audio_unavailable() {
        let perm = map_coreaudio_tap_error(FOURCC_NOPE, "AudioHardwareCreateProcessTap");
        assert_eq!(perm.code, AudioUnavailableCode::BackendError);
        assert!(perm.detail.contains("permission denied"));
        assert!(perm.detail.contains("'nope'"));

        let unop = map_coreaudio_tap_error(FOURCC_UNOP, "AudioHardwareCreateProcessTap");
        assert_eq!(unop.code, AudioUnavailableCode::NotSupported);
    }

    #[test]
    fn coreaudio_selector_and_aggregate_dictionary_keys_match_sdk() {
        assert_eq!(TAP_DESCRIPTION_SET_PRIVATE_SELECTOR, "setPrivate:");
        assert_eq!(AGGREGATE_DEVICE_TAP_LIST_KEY, "taps");
        assert_eq!(AGGREGATE_DEVICE_TAP_AUTO_START_KEY, "tapautostart");
        #[cfg(not(target_os = "macos"))]
        assert!(!is_supported());
    }
}
