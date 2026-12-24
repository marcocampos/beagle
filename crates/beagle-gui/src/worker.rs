use beagle_core::{
    BlockDevice, CancelToken, DeviceEvent, DeviceFilter, ImageInfo, UpdateCheckResult,
    check_for_updates, default_backend, inspect_image,
};
use eframe::egui;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};

/// Background messages sent by the device hotplug watcher, image inspector, and update checker.
#[derive(Debug)]
pub enum BackgroundMsg {
    DeviceListSnapshot(Result<Vec<BlockDevice>, String>),
    Hotplug(DeviceEvent),
    ImageInspected {
        path: PathBuf,
        result: Result<ImageInfo, String>,
    },
    UpdateChecked {
        manual: bool,
        result: Result<UpdateCheckResult, String>,
    },
}

/// Spawns a one-shot device refresh + long-lived OS hotplug watcher (`DiskArbitration` on macOS,
/// polling diff on Linux) that wakes `egui` whenever drives are plugged or unplugged.
pub fn start_device_watcher(
    cancel: CancelToken,
    ctx: egui::Context,
) -> (mpsc::Sender<BackgroundMsg>, Receiver<BackgroundMsg>) {
    let (tx, rx) = mpsc::channel();

    // 1. Immediate initial snapshot so drives appear within ~10 ms on launch
    let tx_init = tx.clone();
    let ctx_init = ctx.clone();
    std::thread::spawn(move || {
        let res = default_backend()
            .list_devices(&DeviceFilter::all())
            .map_err(|e| e.to_string());
        let _ = tx_init.send(BackgroundMsg::DeviceListSnapshot(res));
        ctx_init.request_repaint();
    });

    // 2. Real-time hotplug watcher thread
    let tx_watch = tx.clone();
    std::thread::spawn(move || {
        let backend = default_backend();
        let _ = backend.watch_devices(&DeviceFilter::all(), &cancel, &mut |ev| {
            let _ = tx_watch.send(BackgroundMsg::Hotplug(ev));
            ctx.request_repaint();
        });
    });

    (tx, rx)
}

/// Triggers an asynchronous full device list refresh.
pub fn refresh_devices_async(tx: mpsc::Sender<BackgroundMsg>, ctx: egui::Context) {
    std::thread::spawn(move || {
        let res = default_backend()
            .list_devices(&DeviceFilter::all())
            .map_err(|e| e.to_string());
        let _ = tx.send(BackgroundMsg::DeviceListSnapshot(res));
        ctx.request_repaint();
    });
}

/// Inspects an ISO/IMG file asynchronously so large images never block the GUI thread.
pub fn inspect_image_async(path: PathBuf, tx: mpsc::Sender<BackgroundMsg>, ctx: egui::Context) {
    std::thread::spawn(move || {
        let result = inspect_image(&path).map_err(|e| e.to_string());
        let _ = tx.send(BackgroundMsg::ImageInspected { path, result });
        ctx.request_repaint();
    });
}

/// Checks GitHub Releases asynchronously for a newer Beagle release.
pub fn check_updates_async(manual: bool, tx: mpsc::Sender<BackgroundMsg>, ctx: egui::Context) {
    std::thread::spawn(move || {
        let result = check_for_updates().map_err(|e| e.to_string());
        let _ = tx.send(BackgroundMsg::UpdateChecked { manual, result });
        ctx.request_repaint();
    });
}
