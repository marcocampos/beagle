use beagle_core::{
    CancelToken, DeviceFilter, FlashEngine, FlashOptions, FnProgress, ProgressEvent,
    default_backend, inspect_image,
};
use serde::Serialize;
use std::any::Any;
use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// Opaque handle to a cooperative cancellation token owned by C/GUI callers.
pub struct BeagleCancelToken {
    inner: CancelToken,
}

/// Callback invoked for each JSON-serialized `ProgressEvent`.
///
/// # Thread Safety
/// `on_event` and `user_data` must remain valid for the duration of the `beagle_flash_json` call
/// and must be safe to invoke from the calling thread (or any worker thread spawned by an engine
/// operation).
pub type BeagleEventCallback = extern "C" fn(event_json: *const c_char, user_data: *mut c_void);

#[derive(Serialize)]
struct FfiEnvelope<T: Serialize> {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_message: Option<String>,
}

fn format_panic_payload(payload: Box<dyn Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unexpected internal panic".to_string()
    }
}

fn envelope_to_c_json<T: Serialize>(envelope: FfiEnvelope<T>) -> *mut c_char {
    let json = serde_json::to_string(&envelope).unwrap_or_else(|_| {
        r#"{"ok":false,"error_code":"SERIALIZE_ERROR","error_message":"JSON serialization failed"}"#
            .to_string()
    });
    CString::new(json)
        .unwrap_or_else(|_| c"{}".to_owned())
        .into_raw()
}

fn to_c_json<T: Serialize>(result: beagle_core::Result<T>) -> *mut c_char {
    let envelope = match result {
        Ok(data) => FfiEnvelope {
            ok: true,
            data: Some(data),
            error_code: None,
            error_message: None,
        },
        Err(err) => FfiEnvelope {
            ok: false,
            data: None,
            error_code: Some(err.code()),
            error_message: Some(err.to_string()),
        },
    };
    envelope_to_c_json(envelope)
}

fn catch_ffi_json<T, F>(f: F) -> *mut c_char
where
    T: Serialize,
    F: FnOnce() -> beagle_core::Result<T>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(res) => to_c_json(res),
        Err(payload) => envelope_to_c_json::<()>(FfiEnvelope {
            ok: false,
            data: None,
            error_code: Some("PANIC"),
            error_message: Some(format!("internal panic: {}", format_panic_payload(payload))),
        }),
    }
}

/// # Safety
/// If `ptr` is non-null, it must point to a valid NUL-terminated C string readable for the
/// duration of this call.
unsafe fn read_c_str(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `ptr` is a valid NUL-terminated C string.
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(ToOwned::to_owned)
}

/// Returns the crate version as a static null-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub extern "C" fn beagle_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}

/// Frees a JSON string returned by any `beagle_*_json` function.
///
/// # Safety
/// `ptr` must be null or a pointer previously returned by `beagle-ffi`, and must not be freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn beagle_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Caller guarantees `ptr` was allocated via `CString::into_raw` by `beagle-ffi`.
            unsafe {
                drop(CString::from_raw(ptr));
            }
        }));
    }
}

/// Creates a new cancellation token. Must be freed with `beagle_cancel_token_free`.
#[unsafe(no_mangle)]
pub extern "C" fn beagle_cancel_token_new() -> *mut BeagleCancelToken {
    catch_unwind(|| {
        Box::into_raw(Box::new(BeagleCancelToken {
            inner: CancelToken::new(),
        }))
    })
    .unwrap_or(std::ptr::null_mut())
}

/// Signals cancellation on a running flash operation sharing `token`.
///
/// # Safety
/// `token` must be null or a valid pointer returned by `beagle_cancel_token_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn beagle_cancel_token_cancel(token: *mut BeagleCancelToken) {
    if !token.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Caller guarantees `token` points to a live `BeagleCancelToken` allocated by
            // `beagle_cancel_token_new`; `CancelToken::cancel` only performs an atomic store.
            unsafe {
                (*token).inner.cancel();
            }
        }));
    }
}

/// Frees a cancellation token.
///
/// # Safety
/// `token` must be null or a pointer returned by `beagle_cancel_token_new` that is no longer in use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn beagle_cancel_token_free(token: *mut BeagleCancelToken) {
    if !token.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Caller guarantees `token` was allocated via `Box::into_raw` and is unaliased.
            unsafe {
                drop(Box::from_raw(token));
            }
        }));
    }
}

/// Lists detected block devices as a JSON envelope (`{ ok, data: BlockDevice[], ... }`).
#[unsafe(no_mangle)]
pub extern "C" fn beagle_list_devices_json(include_all: bool) -> *mut c_char {
    catch_ffi_json(|| {
        let backend = default_backend();
        let filter = if include_all {
            DeviceFilter::all()
        } else {
            DeviceFilter::removable_only()
        };
        backend.list_devices(&filter)
    })
}

/// Inspects an image file and returns a JSON envelope (`{ ok, data: ImageInfo, ... }`).
///
/// # Safety
/// `image_path` must be a valid null-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn beagle_inspect_image_json(image_path: *const c_char) -> *mut c_char {
    catch_ffi_json(|| {
        // SAFETY: Caller guarantees `image_path` is null or a valid NUL-terminated C string.
        let Some(path) = (unsafe { read_c_str(image_path) }) else {
            return Err(beagle_core::BeagleError::PlatformError(
                "null or non-UTF-8 image_path".into(),
            ));
        };
        inspect_image(path)
    })
}

/// Flashes an image to `target` using JSON-serialized `FlashOptions` (or null for defaults).
///
/// # Safety
/// String pointers must be valid UTF-8 C strings; `cancel` may be null; `on_event` may be null;
/// if `on_event` is provided, `user_data` must be valid for the entire duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn beagle_flash_json(
    image_path: *const c_char,
    target: *const c_char,
    options_json: *const c_char,
    cancel: *const BeagleCancelToken,
    on_event: Option<BeagleEventCallback>,
    user_data: *mut c_void,
) -> *mut c_char {
    catch_ffi_json(|| {
        // SAFETY: Caller guarantees all C string pointers are null or valid NUL-terminated strings.
        let Some(img) = (unsafe { read_c_str(image_path) }) else {
            return Err(beagle_core::BeagleError::PlatformError(
                "null or non-UTF-8 image_path".into(),
            ));
        };
        // SAFETY: Same as above.
        let Some(tgt) = (unsafe { read_c_str(target) }) else {
            return Err(beagle_core::BeagleError::PlatformError(
                "null or non-UTF-8 target".into(),
            ));
        };

        // SAFETY: Same as above.
        let options: FlashOptions = match unsafe { read_c_str(options_json) } {
            Some(json) if !json.trim().is_empty() => serde_json::from_str(&json).map_err(|e| {
                beagle_core::BeagleError::PlatformError(format!("invalid options_json: {e}"))
            })?,
            _ => FlashOptions::default(),
        };

        let cancel_token = if cancel.is_null() {
            CancelToken::new()
        } else {
            // SAFETY: Caller guarantees `cancel` points to a valid `BeagleCancelToken`; cloning
            // increments the internal `Arc` refcount.
            unsafe { (*cancel).inner.clone() }
        };

        // Wrap raw `user_data` pointer so `FnProgress` satisfies `Send + Sync`.
        // `FlashEngine::flash` invokes `ProgressReporter::on_event` synchronously on the calling
        // thread, and callers must keep `user_data` valid for the lifetime of this call.
        struct CallbackUserData(*mut c_void);
        impl CallbackUserData {
            fn as_ptr(&self) -> *mut c_void {
                self.0
            }
        }
        // SAFETY: `BeagleEventCallback` documents that `user_data` is opaque to Rust and remains
        // valid and safe to pass to `on_event` for the duration of `beagle_flash_json`.
        unsafe impl Send for CallbackUserData {}
        // SAFETY: Same as `Send` above.
        unsafe impl Sync for CallbackUserData {}
        let user_ptr = CallbackUserData(user_data);

        let reporter = FnProgress(move |event: ProgressEvent| {
            if let Some(cb) = on_event
                && let Ok(json) = serde_json::to_string(&event)
                && let Ok(cstr) = CString::new(json)
            {
                cb(cstr.as_ptr(), user_ptr.as_ptr());
            }
        });

        let backend = default_backend();
        let engine = FlashEngine::new(backend.as_ref());
        engine.flash(&img, &tgt, &options, &reporter, &cancel_token)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_version_and_cancel_token_lifecycle() {
        // SAFETY: `beagle_version` returns a static NUL-terminated UTF-8 string.
        let ver = unsafe { CStr::from_ptr(beagle_version()) }
            .to_str()
            .unwrap();
        assert!(!ver.is_empty());

        let tok = beagle_cancel_token_new();
        assert!(!tok.is_null());
        // SAFETY: `tok` was freshly allocated by `beagle_cancel_token_new` and freed once below.
        unsafe {
            assert!(!(*tok).inner.is_cancelled());
            beagle_cancel_token_cancel(tok);
            assert!((*tok).inner.is_cancelled());
            beagle_cancel_token_free(tok);
        }
    }

    #[test]
    fn ffi_inspect_missing_image_returns_error_envelope() {
        let path = CString::new("/nonexistent/beagle_missing.iso").unwrap();
        // SAFETY: `path` is a valid NUL-terminated C string.
        let ptr = unsafe { beagle_inspect_image_json(path.as_ptr()) };
        assert!(!ptr.is_null());
        // SAFETY: `ptr` was returned by `beagle_inspect_image_json` as a valid NUL-terminated C string.
        let json_str = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        // SAFETY: `ptr` was allocated by `beagle-ffi` and is freed exactly once here.
        unsafe { beagle_string_free(ptr) };

        let val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(val["ok"], false);
        assert_eq!(val["error_code"], "INVALID_IMAGE");
    }

    #[test]
    fn ffi_panic_is_caught_and_serialized_as_error_envelope() {
        let ptr = catch_ffi_json::<(), _>(|| panic!("simulated FFI boundary panic"));
        assert!(!ptr.is_null());
        // SAFETY: `ptr` was returned by `catch_ffi_json` as a valid NUL-terminated C string.
        let json_str = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        // SAFETY: `ptr` was allocated by `beagle-ffi` and is freed exactly once here.
        unsafe { beagle_string_free(ptr) };

        let val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(val["ok"], false);
        assert_eq!(val["error_code"], "PANIC");
        assert!(
            val["error_message"]
                .as_str()
                .unwrap_or("")
                .contains("simulated FFI boundary panic")
        );
    }
}
