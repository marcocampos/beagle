use beagle_core::{
    CancelToken, DeviceFilter, FlashEngine, FlashOptions, FnProgress, ProgressEvent,
    default_backend, inspect_image,
};
use serde::Serialize;
use std::ffi::{CStr, CString, c_char, c_void};

/// Opaque handle to a cooperative cancellation token owned by C/GUI callers.
pub struct BeagleCancelToken {
    inner: CancelToken,
}

/// Callback invoked for each JSON-serialized `ProgressEvent`.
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
    let json = serde_json::to_string(&envelope).unwrap_or_else(|_| {
        r#"{"ok":false,"error_code":"SERIALIZE_ERROR","error_message":"JSON serialization failed"}"#
            .to_string()
    });
    CString::new(json)
        .unwrap_or_else(|_| CString::new("{}").unwrap())
        .into_raw()
}

unsafe fn read_c_str(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(|s| s.to_string())
}

/// Returns the crate version as a static null-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub extern "C" fn beagle_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}

/// Frees a JSON string returned by any `beagle_*_json` function.
///
/// # Safety
/// `ptr` must be null or a pointer previously returned by `beagle-ffi`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn beagle_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            drop(CString::from_raw(ptr));
        }
    }
}

/// Creates a new cancellation token. Must be freed with `beagle_cancel_token_free`.
#[unsafe(no_mangle)]
pub extern "C" fn beagle_cancel_token_new() -> *mut BeagleCancelToken {
    Box::into_raw(Box::new(BeagleCancelToken {
        inner: CancelToken::new(),
    }))
}

/// Signals cancellation on a running flash operation sharing `token`.
///
/// # Safety
/// `token` must be a valid pointer returned by `beagle_cancel_token_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn beagle_cancel_token_cancel(token: *mut BeagleCancelToken) {
    if !token.is_null() {
        unsafe {
            (*token).inner.cancel();
        }
    }
}

/// Frees a cancellation token.
///
/// # Safety
/// `token` must be null or a pointer returned by `beagle_cancel_token_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn beagle_cancel_token_free(token: *mut BeagleCancelToken) {
    if !token.is_null() {
        unsafe {
            drop(Box::from_raw(token));
        }
    }
}

/// Lists detected block devices as a JSON envelope (`{ ok, data: BlockDevice[], ... }`).
#[unsafe(no_mangle)]
pub extern "C" fn beagle_list_devices_json(include_all: bool) -> *mut c_char {
    let backend = default_backend();
    let filter = if include_all {
        DeviceFilter::all()
    } else {
        DeviceFilter::removable_only()
    };
    to_c_json(backend.list_devices(&filter))
}

/// Inspects an image file and returns a JSON envelope (`{ ok, data: ImageInfo, ... }`).
///
/// # Safety
/// `image_path` must be a valid null-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn beagle_inspect_image_json(image_path: *const c_char) -> *mut c_char {
    let Some(path) = (unsafe { read_c_str(image_path) }) else {
        return to_c_json::<()>(Err(beagle_core::BeagleError::PlatformError(
            "null or non-UTF-8 image_path".into(),
        )));
    };
    to_c_json(inspect_image(path))
}

/// Flashes an image to `target` using JSON-serialized `FlashOptions` (or null for defaults).
///
/// # Safety
/// String pointers must be valid UTF-8 C strings; `cancel` may be null; `on_event` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn beagle_flash_json(
    image_path: *const c_char,
    target: *const c_char,
    options_json: *const c_char,
    cancel: *const BeagleCancelToken,
    on_event: Option<BeagleEventCallback>,
    user_data: *mut c_void,
) -> *mut c_char {
    let Some(img) = (unsafe { read_c_str(image_path) }) else {
        return to_c_json::<()>(Err(beagle_core::BeagleError::PlatformError(
            "null or non-UTF-8 image_path".into(),
        )));
    };
    let Some(tgt) = (unsafe { read_c_str(target) }) else {
        return to_c_json::<()>(Err(beagle_core::BeagleError::PlatformError(
            "null or non-UTF-8 target".into(),
        )));
    };

    let options: FlashOptions = match unsafe { read_c_str(options_json) } {
        Some(json) if !json.trim().is_empty() => match serde_json::from_str(&json) {
            Ok(opts) => opts,
            Err(e) => {
                return to_c_json::<()>(Err(beagle_core::BeagleError::PlatformError(format!(
                    "invalid options_json: {e}"
                ))));
            }
        },
        _ => FlashOptions::default(),
    };

    let cancel_token = if cancel.is_null() {
        CancelToken::new()
    } else {
        unsafe { (*cancel).inner.clone() }
    };

    // Wrap raw user_data pointer for Send+Sync closure (flash executes synchronously on this thread).
    struct SendPtr(*mut c_void);
    impl SendPtr {
        fn as_ptr(&self) -> *mut c_void {
            self.0
        }
    }
    unsafe impl Send for SendPtr {}
    unsafe impl Sync for SendPtr {}
    let user_ptr = SendPtr(user_data);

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
    to_c_json(engine.flash(&img, &tgt, &options, &reporter, &cancel_token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_version_and_cancel_token_lifecycle() {
        let ver = unsafe { CStr::from_ptr(beagle_version()) }.to_str().unwrap();
        assert!(!ver.is_empty());

        let tok = beagle_cancel_token_new();
        assert!(!tok.is_null());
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
        let ptr = unsafe { beagle_inspect_image_json(path.as_ptr()) };
        assert!(!ptr.is_null());
        let json_str = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        unsafe { beagle_string_free(ptr) };

        let val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(val["ok"], false);
        assert_eq!(val["error_code"], "INVALID_IMAGE");
    }
}
