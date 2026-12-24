use beagle_core::{
    CancelToken, DeviceSafetyPolicy, DiskCheckMode, DiskCheckOptions, DiskCheckReport, DiskChecker,
    DownloadOptions, DownloadQuery, FileChecksums, FlashEngine, FlashMode, FlashOptions,
    FlashReport, FlashStage, FnProgress, FreeDosOptions, FreeDosReport, IsoDownloader,
    IsoFilesystem, MultiBootInitOptions, MultiBootReport, PartitionScheme, ProgressEvent,
    TargetSystem, add_multiboot_iso, compute_file_checksums, create_freedos_usb, default_backend,
    init_multiboot_usb,
};
use eframe::egui;
#[cfg(target_os = "macos")]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::Read;
#[cfg(target_os = "linux")]
use std::io::{BufRead, BufReader};
#[cfg(target_os = "macos")]
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// RAII cleanup guard for temporary files created during elevated runs.
struct TempFileGuard(PathBuf);

impl TempFileGuard {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Atomically creates a private (`0o600`, `O_EXCL`) file on disk.
fn create_private_file(path: &Path) -> std::io::Result<fs::File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// High-level job dispatched from the GUI to a background worker thread.
#[derive(Debug, Clone)]
pub enum GuiJob {
    Flash {
        image: PathBuf,
        target: String,
        options: FlashOptions,
    },
    Check {
        target: String,
        options: DiskCheckOptions,
    },
    FreeDos {
        target: String,
        options: FreeDosOptions,
    },
    MultiBootInit {
        target: String,
        options: MultiBootInitOptions,
    },
    MultiBootAdd {
        target: String,
        iso: PathBuf,
        verify: bool,
        allow_unsafe: bool,
    },
    DownloadAndFlash {
        query: DownloadQuery,
        dl_dir: PathBuf,
        target: String,
        options: FlashOptions,
    },
}

/// Progress/completion updates for the async `#` Checksum modal.
#[derive(Debug, Clone)]
pub enum ChecksumUpdate {
    Progress(f32),
    Done(FileChecksums),
    Failed(String),
}

/// Status updates streamed from the background job worker back to the GUI thread.
#[derive(Debug, Clone)]
pub enum JobUpdate {
    Progress(ProgressEvent),
    Finished {
        summary: String,
        detail: String,
        passed: bool,
    },
    Downloaded {
        path: PathBuf,
        summary: String,
        detail: String,
    },
    Failed(String),
}

/// Returns `true` when the GUI process already has effective root privileges.
pub fn is_root() -> bool {
    // SAFETY: `geteuid` is a thread-safe POSIX syscall with no preconditions or pointer arguments.
    unsafe { libc::geteuid() == 0 }
}

/// Finds the sibling `beagle` CLI binary (next to `beagle-gui` or on `PATH`) for elevated runs.
pub fn locate_beagle_cli() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("beagle");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("beagle");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

/// Builds the exact `beagle --json ...` CLI argument vector corresponding to `job`.
pub fn build_cli_args(job: &GuiJob) -> Vec<String> {
    let mut args = vec!["--json".to_string()];
    match job {
        GuiJob::Flash {
            image,
            target,
            options,
        } => {
            args.push("flash".into());
            args.push("--yes".into());
            args.push("--mode".into());
            args.push(match options.mode {
                FlashMode::Auto => "auto".into(),
                FlashMode::Raw => "raw".into(),
                FlashMode::Iso => "iso".into(),
            });
            if let Some(scheme) = options.partition_scheme {
                args.push("--scheme".into());
                args.push(match scheme {
                    PartitionScheme::Gpt => "gpt".into(),
                    PartitionScheme::Mbr => "mbr".into(),
                });
            }
            args.push("--target-system".into());
            args.push(match options.target_system {
                TargetSystem::Auto => "auto".into(),
                TargetSystem::Uefi => "uefi".into(),
                TargetSystem::Bios => "bios".into(),
            });
            args.push("--fs".into());
            args.push(match options.iso_filesystem {
                IsoFilesystem::Auto => "auto".into(),
                IsoFilesystem::Fat32 => "fat32".into(),
                IsoFilesystem::Exfat => "exfat".into(),
            });
            if let Some(ref lbl) = options.volume_label
                && !lbl.trim().is_empty()
            {
                args.push("--label".into());
                args.push(lbl.trim().to_string());
            }
            if !options.verify {
                args.push("--no-verify".into());
            }
            if options.eject {
                args.push("--eject".into());
            }
            if options.safety.allow_unsafe_target {
                args.push("--allow-unsafe".into());
            }
            if options.windows_unattend.bypass_hardware_checks {
                args.push("--win-bypass-hw".into());
            }
            if options.windows_unattend.bypass_msa {
                args.push("--win-bypass-msa".into());
            }
            if options.windows_unattend.disable_privacy_questions {
                args.push("--win-disable-privacy".into());
            }
            if options.windows_unattend.disable_bitlocker {
                args.push("--win-disable-bitlocker".into());
            }
            if let Some(ref user) = options.windows_unattend.local_account
                && !user.trim().is_empty()
            {
                args.push("--win-local-user".into());
                args.push(user.trim().to_string());
            }
            if let Some(idx) = options.windows_unattend.image_index {
                args.push("--win-edition-index".into());
                args.push(idx.to_string());
            }
            for drv in &options.win_driver_dirs {
                args.push("--win-driver".into());
                args.push(drv.to_string_lossy().into_owned());
            }
            if let Some(mib) = options.persist_mib {
                args.push("--persist-mib".into());
                args.push(mib.to_string());
            }
            if let Some(ref plbl) = options.persist_label
                && !plbl.trim().is_empty()
            {
                args.push("--persist-label".into());
                args.push(plbl.trim().to_string());
            }
            args.push(image.to_string_lossy().into_owned());
            args.push(target.clone());
        }
        GuiJob::Check { target, options } => {
            args.push("check".into());
            args.push("--yes".into());
            match options.mode {
                DiskCheckMode::QuickFakeCapacity => {
                    args.push("--mode".into());
                    args.push("quick".into());
                }
                DiskCheckMode::FullBadBlocks { passes } => {
                    args.push("--mode".into());
                    args.push("full".into());
                    args.push("--passes".into());
                    args.push(passes.to_string());
                }
            }
            if options.safety.allow_unsafe_target {
                args.push("--allow-unsafe".into());
            }
            args.push(target.clone());
        }
        GuiJob::FreeDos { target, options } => {
            args.push("freedos".into());
            args.push("--yes".into());
            args.push("--label".into());
            args.push(options.volume_label.clone());
            if let Some(ref dir) = options.freedos_dir {
                args.push("--freedos-dir".into());
                args.push(dir.to_string_lossy().into_owned());
            }
            for extra in &options.extra_paths {
                args.push("--copy".into());
                args.push(extra.to_string_lossy().into_owned());
            }
            if !options.verify {
                args.push("--no-verify".into());
            }
            if options.eject {
                args.push("--eject".into());
            }
            if options.safety.allow_unsafe_target {
                args.push("--allow-unsafe".into());
            }
            args.push(target.clone());
        }
        GuiJob::MultiBootInit { target, options } => {
            args.push("multiboot".into());
            args.push("init".into());
            args.push("--yes".into());
            args.push("--label".into());
            args.push(options.volume_label.clone());
            for iso in &options.initial_isos {
                args.push("--iso".into());
                args.push(iso.to_string_lossy().into_owned());
            }
            if !options.verify {
                args.push("--no-verify".into());
            }
            if options.eject {
                args.push("--eject".into());
            }
            if options.safety.allow_unsafe_target {
                args.push("--allow-unsafe".into());
            }
            args.push(target.clone());
        }
        GuiJob::MultiBootAdd {
            target,
            iso,
            verify,
            allow_unsafe,
        } => {
            args.push("multiboot".into());
            args.push("add".into());
            if !verify {
                args.push("--no-verify".into());
            }
            if *allow_unsafe {
                args.push("--allow-unsafe".into());
            }
            args.push(target.clone());
            args.push(iso.to_string_lossy().into_owned());
        }
        GuiJob::DownloadAndFlash {
            query,
            dl_dir,
            target,
            options,
        } => {
            args.push("flash".into());
            args.push("--yes".into());
            if !options.verify {
                args.push("--no-verify".into());
            }
            if options.eject {
                args.push("--eject".into());
            }
            if options.safety.allow_unsafe_target {
                args.push("--allow-unsafe".into());
            }
            if let Some(ref v) = query.variant {
                args.push("--dl-variant".into());
                args.push(v.clone());
            }
            if let Some(ref ver) = query.version {
                args.push("--dl-version".into());
                args.push(ver.clone());
            }
            args.push("--dl-arch".into());
            args.push(query.arch.as_str().into());
            if let Some(ref lang) = query.language {
                args.push("--dl-lang".into());
                args.push(lang.clone());
            }
            args.push("--dl-dir".into());
            args.push(dl_dir.to_string_lossy().into_owned());
            args.push(format!("download:{}", query.distro.as_str()));
            args.push(target.clone());
        }
    }
    args
}

/// Safely POSIX-single-quotes an argument for shell execution.
pub fn shell_quote_posix(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Escapes a shell command string for embedding inside AppleScript double quotes (`do shell script "..."`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn applescript_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
    out
}

/// Executes `job` on a worker thread: directly in-process when already root, or via OS-native
/// graphical privilege elevation (`osascript` on macOS, `pkexec` on Linux) when unprivileged.
pub fn spawn_job(job: GuiJob, cancel: CancelToken, tx: Sender<JobUpdate>, ctx: egui::Context) {
    std::thread::spawn(move || {
        let send = move |upd: JobUpdate| {
            let _ = tx.send(upd);
            ctx.request_repaint();
        };

        if is_root() {
            run_in_process(&job, &cancel, &send);
            return;
        }

        let Some(cli_bin) = locate_beagle_cli() else {
            send(JobUpdate::Failed(
                "Root privileges are required and the `beagle` CLI binary could not be found next to `beagle-gui` or in PATH. Build both with `cargo build --release --workspace` or run `beagle-gui` with sudo.".into(),
            ));
            return;
        };

        let args = build_cli_args(&job);
        #[cfg(target_os = "macos")]
        run_elevated_macos(&cli_bin, &args, &job, &cancel, &send);

        #[cfg(target_os = "linux")]
        run_elevated_linux(&cli_bin, &args, &job, &cancel, &send);

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (cli_bin, args);
            send(JobUpdate::Failed(
                "Privilege elevation is only supported on macOS and Linux.".into(),
            ));
        }
    });
}

fn run_in_process(job: &GuiJob, cancel: &CancelToken, send: &(dyn Fn(JobUpdate) + Send + Sync)) {
    let backend = default_backend();
    let reporter = FnProgress(|ev| send(JobUpdate::Progress(ev)));

    match job {
        GuiJob::Flash {
            image,
            target,
            options,
        } => match FlashEngine::new(backend.as_ref())
            .flash(image, target, options, &reporter, cancel)
        {
            Ok(rep) => {
                let (summary, detail) = format_flash_report(&rep);
                send(JobUpdate::Finished {
                    summary,
                    detail,
                    passed: true,
                });
            }
            Err(e) => send(JobUpdate::Failed(e.to_string())),
        },
        GuiJob::Check { target, options } => {
            match DiskChecker::new(backend.as_ref()).check(target, options, &reporter, cancel) {
                Ok(rep) => {
                    let (summary, detail) = format_check_report(&rep);
                    send(JobUpdate::Finished {
                        summary,
                        detail,
                        passed: rep.passed,
                    });
                }
                Err(e) => send(JobUpdate::Failed(e.to_string())),
            }
        }
        GuiJob::FreeDos { target, options } => {
            match create_freedos_usb(backend.as_ref(), target, options, &reporter, cancel) {
                Ok(rep) => {
                    let (summary, detail) = format_freedos_report(&rep);
                    send(JobUpdate::Finished {
                        summary,
                        detail,
                        passed: true,
                    });
                }
                Err(e) => send(JobUpdate::Failed(e.to_string())),
            }
        }
        GuiJob::MultiBootInit { target, options } => {
            match init_multiboot_usb(backend.as_ref(), target, options, &reporter, cancel) {
                Ok(rep) => {
                    let (summary, detail) = format_multiboot_report(&rep);
                    send(JobUpdate::Finished {
                        summary,
                        detail,
                        passed: true,
                    });
                }
                Err(e) => send(JobUpdate::Failed(e.to_string())),
            }
        }
        GuiJob::MultiBootAdd {
            target,
            iso,
            verify,
            allow_unsafe,
        } => {
            let safety = DeviceSafetyPolicy {
                allow_unsafe_target: *allow_unsafe,
            };
            match add_multiboot_iso(
                backend.as_ref(),
                target,
                iso,
                &safety,
                *verify,
                &reporter,
                cancel,
            ) {
                Ok(rep) => {
                    let (summary, detail) = format_multiboot_report(&rep);
                    send(JobUpdate::Finished {
                        summary,
                        detail,
                        passed: true,
                    });
                }
                Err(e) => send(JobUpdate::Failed(e.to_string())),
            }
        }
        GuiJob::DownloadAndFlash {
            query,
            dl_dir,
            target,
            options,
        } => {
            let downloader = IsoDownloader::new();
            let release = match downloader.resolve(query) {
                Ok(rel) => rel,
                Err(e) => {
                    send(JobUpdate::Failed(e.to_string()));
                    return;
                }
            };
            let dl_opts = DownloadOptions {
                output_dir: dl_dir.clone(),
                output_path: None,
                resume: true,
                verify_sha256: options.verify,
                overwrite: false,
            };
            let dl_rep = match downloader.download(&release, &dl_opts, &reporter, cancel) {
                Ok(r) => r,
                Err(e) => {
                    send(JobUpdate::Failed(e.to_string()));
                    return;
                }
            };
            match FlashEngine::new(backend.as_ref()).flash(
                &dl_rep.output_path,
                target,
                options,
                &reporter,
                cancel,
            ) {
                Ok(rep) => {
                    let (summary, detail) = format_flash_report(&rep);
                    send(JobUpdate::Finished {
                        summary,
                        detail,
                        passed: true,
                    });
                }
                Err(e) => send(JobUpdate::Failed(e.to_string())),
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn run_elevated_macos(
    cli_bin: &Path,
    args: &[String],
    job: &GuiJob,
    cancel: &CancelToken,
    send: &dyn Fn(JobUpdate),
) {
    let run_id = Uuid::new_v4();
    let log_guard = TempFileGuard(std::env::temp_dir().join(format!("beagle-gui-{run_id}.ndjson")));
    let cancel_guard =
        TempFileGuard(std::env::temp_dir().join(format!("beagle-gui-cancel-{run_id}.flag")));

    if let Err(e) = create_private_file(log_guard.path()) {
        send(JobUpdate::Failed(format!(
            "Failed to create temporary progress stream: {e}"
        )));
        return;
    }

    // Build POSIX-quoted shell command passing `--cancel-file` (so non-root GUI can cancel the
    // root `beagle` process cleanly without `EPERM`) and redirecting output to `log_guard`.
    let mut cmd_parts = vec![
        shell_quote_posix(&cli_bin.to_string_lossy()),
        "--cancel-file".to_string(),
        shell_quote_posix(&cancel_guard.path().to_string_lossy()),
    ];
    for a in args {
        cmd_parts.push(shell_quote_posix(a));
    }
    let shell_cmd = format!(
        "{} > {} 2>&1",
        cmd_parts.join(" "),
        shell_quote_posix(&log_guard.path().to_string_lossy())
    );
    let script = format!(
        "do shell script \"{}\" with administrator privileges",
        applescript_escape(&shell_cmd)
    );

    let mut child = match Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            send(JobUpdate::Failed(format!(
                "Failed to launch macOS auth dialog: {e}"
            )));
            return;
        }
    };

    // Tail the NDJSON stream while `osascript` runs for real-time progress bar updates
    let mut read_offset = 0u64;
    let mut all_output = String::new();
    let mut line_remainder = String::new();

    loop {
        if cancel.is_cancelled() {
            // Signal the elevated root `beagle` child cooperatively via the private cancel file so
            // it stops writing cleanly instead of continuing as an orphaned root process.
            let _ = create_private_file(cancel_guard.path());
            let grace_deadline = Instant::now() + Duration::from_secs(3);
            let mut exited = false;
            while Instant::now() < grace_deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    exited = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if !exited {
                let _ = child.kill();
                let _ = child.wait();
            }
            send(JobUpdate::Failed("Operation cancelled by user.".into()));
            return;
        }

        drain_file_lines(
            log_guard.path(),
            &mut read_offset,
            &mut line_remainder,
            &mut all_output,
            send,
        );

        match child.try_wait() {
            Ok(Some(status)) => {
                // Final drain after exit
                drain_file_lines(
                    log_guard.path(),
                    &mut read_offset,
                    &mut line_remainder,
                    &mut all_output,
                    send,
                );
                if !line_remainder.trim().is_empty() {
                    process_ndjson_line(line_remainder.trim(), send);
                    all_output.push_str(&line_remainder);
                }

                let mut osa_err = String::new();
                if let Some(mut se) = child.stderr.take() {
                    let _ = se.read_to_string(&mut osa_err);
                }

                if status.success() {
                    emit_final_json_report(job, &all_output, send);
                } else {
                    let err_msg = extract_error_from_output(&all_output, &osa_err);
                    send(JobUpdate::Failed(err_msg));
                }
                return;
            }
            Ok(None) => {
                std::thread::sleep(Duration::from_millis(80));
            }
            Err(e) => {
                send(JobUpdate::Failed(format!(
                    "Elevated process wait failed: {e}"
                )));
                return;
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn drain_file_lines(
    path: &Path,
    read_offset: &mut u64,
    remainder: &mut String,
    all_output: &mut String,
    send: &dyn Fn(JobUpdate),
) {
    let Ok(mut f) = File::open(path) else { return };
    if f.seek(SeekFrom::Start(*read_offset)).is_err() {
        return;
    }
    let mut chunk = String::new();
    if let Ok(n) = f.read_to_string(&mut chunk)
        && n > 0
    {
        *read_offset += n as u64;
        all_output.push_str(&chunk);
        remainder.push_str(&chunk);
        while let Some(idx) = remainder.find('\n') {
            let line = remainder[..idx].trim().to_string();
            remainder.drain(..=idx);
            if !line.is_empty() {
                process_ndjson_line(&line, send);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn run_elevated_linux(
    cli_bin: &Path,
    args: &[String],
    job: &GuiJob,
    cancel: &CancelToken,
    send: &dyn Fn(JobUpdate),
) {
    let cancel_guard = TempFileGuard(
        std::env::temp_dir().join(format!("beagle-gui-cancel-{}.flag", Uuid::new_v4())),
    );

    let mut child = match Command::new("pkexec")
        .arg(cli_bin)
        .arg("--cancel-file")
        .arg(cancel_guard.path())
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            send(JobUpdate::Failed(format!(
                "Failed to invoke pkexec (Polkit): {e}. Ensure polkit is installed or run `beagle-gui` with sudo."
            )));
            return;
        }
    };

    // Background bridge that creates `cancel_guard` as soon as the user clicks Cancel, even
    // while `reader.lines()` is blocked waiting for stdout from the root `beagle` process.
    let bridge_stop = Arc::new(AtomicBool::new(false));
    let bridge_stop_bg = Arc::clone(&bridge_stop);
    let cancel_bg = cancel.clone();
    let cancel_path_bg = cancel_guard.path().to_path_buf();
    let bridge = std::thread::spawn(move || {
        while !bridge_stop_bg.load(Ordering::Acquire) {
            if cancel_bg.is_cancelled() {
                let _ = create_private_file(&cancel_path_bg);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });

    let mut all_output = String::new();
    if let Some(stdout) = child.stdout.take() {
        let reader = BufReader::new(stdout);
        for line_res in reader.lines() {
            if cancel.is_cancelled() {
                let _ = create_private_file(cancel_guard.path());
                break;
            }
            if let Ok(line) = line_res {
                all_output.push_str(&line);
                all_output.push('\n');
                process_ndjson_line(line.trim(), send);
            }
        }
    }

    bridge_stop.store(true, Ordering::Release);
    let _ = bridge.join();

    if cancel.is_cancelled() {
        let grace_deadline = Instant::now() + Duration::from_secs(3);
        let mut exited = false;
        while Instant::now() < grace_deadline {
            if let Ok(Some(_)) = child.try_wait() {
                exited = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if !exited {
            let _ = child.kill();
            let _ = child.wait();
        }
        send(JobUpdate::Failed("Operation cancelled by user.".into()));
        return;
    }

    let mut stderr_str = String::new();
    if let Some(mut se) = child.stderr.take() {
        let _ = se.read_to_string(&mut stderr_str);
    }

    match child.wait() {
        Ok(status) if status.success() => emit_final_json_report(job, &all_output, send),
        Ok(_) => send(JobUpdate::Failed(extract_error_from_output(
            &all_output,
            &stderr_str,
        ))),
        Err(e) => send(JobUpdate::Failed(format!(
            "Elevated process wait failed: {e}"
        ))),
    }
}

fn process_ndjson_line(line: &str, send: &dyn Fn(JobUpdate)) {
    if line.starts_with('{')
        && let Ok(ev) = serde_json::from_str::<ProgressEvent>(line)
    {
        send(JobUpdate::Progress(ev));
    }
}

fn emit_final_json_report(job: &GuiJob, all_output: &str, send: &dyn Fn(JobUpdate)) {
    // The CLI emits NDJSON event lines followed by a pretty-printed final JSON report object.
    if let Some(json_start) = all_output.rfind("\n{\n") {
        let tail = &all_output[json_start + 1..];
        match job {
            GuiJob::Flash { .. } | GuiJob::DownloadAndFlash { .. } => {
                if let Ok(rep) = serde_json::from_str::<FlashReport>(tail) {
                    let (summary, detail) = format_flash_report(&rep);
                    send(JobUpdate::Finished {
                        summary,
                        detail,
                        passed: true,
                    });
                    return;
                }
            }
            GuiJob::Check { .. } => {
                if let Ok(rep) = serde_json::from_str::<DiskCheckReport>(tail) {
                    let (summary, detail) = format_check_report(&rep);
                    send(JobUpdate::Finished {
                        summary,
                        detail,
                        passed: rep.passed,
                    });
                    return;
                }
            }
            GuiJob::FreeDos { .. } => {
                if let Ok(rep) = serde_json::from_str::<FreeDosReport>(tail) {
                    let (summary, detail) = format_freedos_report(&rep);
                    send(JobUpdate::Finished {
                        summary,
                        detail,
                        passed: true,
                    });
                    return;
                }
            }
            GuiJob::MultiBootInit { .. } | GuiJob::MultiBootAdd { .. } => {
                if let Ok(rep) = serde_json::from_str::<MultiBootReport>(tail) {
                    let (summary, detail) = format_multiboot_report(&rep);
                    send(JobUpdate::Finished {
                        summary,
                        detail,
                        passed: true,
                    });
                    return;
                }
            }
        }
    }

    send(JobUpdate::Finished {
        summary: "Operation completed successfully".into(),
        detail: String::new(),
        passed: true,
    });
}

fn extract_error_from_output(stdout: &str, stderr: &str) -> String {
    // Look for JSON error envelope `{"error":{"code":...,"message":...}}`
    for src in [stderr, stdout] {
        for line in src.lines().rev() {
            let trimmed = line.trim();
            if trimmed.starts_with('{')
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
                && let Some(msg) = val.pointer("/error/message").and_then(|v| v.as_str())
            {
                return msg.to_string();
            }
        }
    }
    let se = stderr.trim();
    if !se.is_empty() {
        return se.to_string();
    }
    let so = stdout.trim();
    if !so.is_empty() {
        return so.lines().last().unwrap_or(so).to_string();
    }
    "Elevated command failed or was cancelled.".into()
}

pub fn format_bytes_human(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

fn format_flash_report(rep: &FlashReport) -> (String, String) {
    let summary = format!(
        "Flash completed in {:.1}s ({})",
        rep.elapsed_ms as f64 / 1000.0,
        format_bytes_human(rep.bytes_written)
    );
    let mut details = vec![format!("Mode: {:?}", rep.effective_mode)];
    if let Some(s) = rep.partition_scheme {
        details.push(format!("Scheme: {s:?}"));
    }
    if let Some(fs) = rep.filesystem {
        details.push(format!("FS: {fs:?}"));
    }
    if rep.verified {
        details.push("SHA-256 verified".into());
    }
    if let Some(p) = rep.persistence_bytes {
        details.push(format!("Persistence: {}", format_bytes_human(p)));
    }
    (summary, details.join(" • "))
}

fn format_check_report(rep: &DiskCheckReport) -> (String, String) {
    let summary = if rep.passed {
        format!(
            "PASS — {} tested in {:.1}s",
            format_bytes_human(rep.bytes_tested),
            rep.elapsed_ms as f64 / 1000.0
        )
    } else if rep.fake_capacity_detected {
        format!(
            "FAIL — Fake capacity detected ({})",
            if rep.wrap_around_detected {
                "wrap-around"
            } else {
                "write drop"
            }
        )
    } else {
        format!("FAIL — {} bad block(s) detected", rep.bad_block_count)
    };
    let mut details = vec![format!(
        "Write {:.1} MiB/s • Read {:.1} MiB/s",
        rep.write_mb_per_sec, rep.read_mb_per_sec
    )];
    if let Some(real) = rep.estimated_real_bytes {
        details.push(format!(
            "Estimated real capacity: {}",
            format_bytes_human(real)
        ));
    }
    (summary, details.join(" • "))
}

fn format_freedos_report(rep: &FreeDosReport) -> (String, String) {
    let summary = format!(
        "FreeDOS USB '{}' ready ({} files, {:.1}s)",
        rep.volume_label,
        rep.files_written,
        rep.elapsed_ms as f64 / 1000.0
    );
    let detail = format!(
        "{} • {}",
        if rep.used_builtin_shell {
            "Built-in pure-x86 DOS shell"
        } else {
            "Custom FreeDOS system files"
        },
        if rep.verified {
            "SHA-256 verified"
        } else {
            "Unverified"
        }
    );
    (summary, detail)
}

fn format_multiboot_report(rep: &MultiBootReport) -> (String, String) {
    let summary = format!(
        "Multi-Boot USB '{}' ready ({} ISO(s), {:.1}s)",
        rep.volume_label,
        rep.isos_written.len(),
        rep.elapsed_ms as f64 / 1000.0
    );
    let detail = format!(
        "{} • {}",
        format_bytes_human(rep.bytes_written),
        if rep.verified {
            "SHA-256 verified"
        } else {
            "Unverified"
        }
    );
    (summary, detail)
}

/// Resolves and downloads an official OS ISO on a background thread (never requires root).
pub fn spawn_download_job(
    query: DownloadQuery,
    options: DownloadOptions,
    cancel: CancelToken,
    tx: Sender<JobUpdate>,
    ctx: egui::Context,
) {
    std::thread::spawn(move || {
        let send = move |upd: JobUpdate| {
            let _ = tx.send(upd);
            ctx.request_repaint();
        };

        send(JobUpdate::Progress(ProgressEvent::StageChanged {
            stage: FlashStage::Inspecting,
            message: format!(
                "Resolving official {} release metadata...",
                query.distro.display_name()
            ),
        }));

        let downloader = IsoDownloader::new();
        let release = match downloader.resolve(&query) {
            Ok(rel) => rel,
            Err(e) => {
                send(JobUpdate::Failed(e.to_string()));
                return;
            }
        };

        send(JobUpdate::Progress(ProgressEvent::StageChanged {
            stage: FlashStage::Downloading,
            message: format!("Resolved {} -> {}", release.name, release.filename),
        }));

        let reporter = FnProgress(|ev| send(JobUpdate::Progress(ev)));
        match downloader.download(&release, &options, &reporter, &cancel) {
            Ok(rep) => {
                let summary = if rep.skipped_existing {
                    format!(
                        "Verified existing {} (ready to flash)",
                        rep.release.filename
                    )
                } else {
                    format!(
                        "Downloaded {} ({}) in {:.1}s",
                        rep.release.filename,
                        format_bytes_human(rep.total_bytes),
                        rep.elapsed_ms as f64 / 1000.0
                    )
                };
                let detail = format!(
                    "SHA-256: {} • {}",
                    &rep.sha256[..rep.sha256.len().min(16)],
                    if rep.verified {
                        "Verified against official upstream checksum"
                    } else {
                        "Checksum recorded"
                    }
                );
                send(JobUpdate::Downloaded {
                    path: rep.output_path,
                    summary,
                    detail,
                });
            }
            Err(e) => send(JobUpdate::Failed(e.to_string())),
        }
    });
}

/// Downloads a direct URL (e.g., a GitHub Release installer) on a background thread.
pub fn spawn_url_download_job(
    url: String,
    options: DownloadOptions,
    cancel: CancelToken,
    tx: Sender<JobUpdate>,
    ctx: egui::Context,
) {
    std::thread::spawn(move || {
        let send = move |upd: JobUpdate| {
            let _ = tx.send(upd);
            ctx.request_repaint();
        };

        let downloader = IsoDownloader::new();
        let reporter = FnProgress(|ev| send(JobUpdate::Progress(ev)));
        match downloader.download_url(&url, None, &options, &reporter, &cancel) {
            Ok(rep) => {
                let summary = format!(
                    "Downloaded {} ({})",
                    rep.release.filename,
                    format_bytes_human(rep.total_bytes)
                );
                let detail = format!(
                    "Saved to {} • SHA-256: {}",
                    rep.output_path.display(),
                    &rep.sha256[..rep.sha256.len().min(16)]
                );
                send(JobUpdate::Finished {
                    summary,
                    detail,
                    passed: true,
                });
            }
            Err(e) => send(JobUpdate::Failed(e.to_string())),
        }
    });
}

/// Computes MD5, SHA-1, SHA-256, and SHA-512 for `path` on a background thread.
pub fn spawn_checksum_job(
    path: PathBuf,
    cancel: CancelToken,
    tx: Sender<ChecksumUpdate>,
    ctx: egui::Context,
) {
    std::thread::spawn(move || {
        let reporter = FnProgress(|ev| {
            if let ProgressEvent::BytesProgress {
                bytes_done,
                bytes_total: Some(total),
                ..
            } = ev
                && total > 0
            {
                let _ = tx.send(ChecksumUpdate::Progress(
                    (bytes_done as f32 / total as f32).clamp(0.0, 1.0),
                ));
                ctx.request_repaint();
            }
        });

        match compute_file_checksums(&path, &reporter, &cancel) {
            Ok(cs) => {
                let _ = tx.send(ChecksumUpdate::Done(cs));
            }
            Err(e) => {
                let _ = tx.send(ChecksumUpdate::Failed(e.to_string()));
            }
        }
        ctx.request_repaint();
    });
}

/// Whether the bundled `beagle` CLI is already installed on the user's `PATH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliInstallStatus {
    /// Already accessible on `PATH` at `link_path`.
    Installed { link_path: PathBuf },
    /// Bundled sibling CLI exists and can be installed to `target_link`.
    Installable {
        cli_bin: PathBuf,
        target_link: PathBuf,
    },
    /// No sibling `beagle` CLI binary found next to `beagle-gui`.
    Unavailable,
}

fn dir_is_writable(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let probe = dir.join(format!(".beagle-write-probe-{}", std::process::id()));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn find_beagle_on_path() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join("beagle");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// Inspects whether `beagle` is already on `PATH` or can be installed from the bundled binary.
pub fn detect_cli_install_status() -> CliInstallStatus {
    if let Some(existing) = find_beagle_on_path() {
        return CliInstallStatus::Installed {
            link_path: existing,
        };
    }

    let sibling = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("beagle")))
        .filter(|p| p.is_file());

    let Some(cli_bin) = sibling else {
        return CliInstallStatus::Unavailable;
    };

    let target_link = preferred_cli_link_path();
    CliInstallStatus::Installable {
        cli_bin,
        target_link,
    }
}

fn preferred_cli_link_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        let homebrew_bin = PathBuf::from("/opt/homebrew/bin");
        if dir_is_writable(&homebrew_bin) {
            return homebrew_bin.join("beagle");
        }
        PathBuf::from("/usr/local/bin/beagle")
    }
    #[cfg(not(target_os = "macos"))]
    {
        if std::env::var_os("APPIMAGE").is_some()
            && let Some(home) = std::env::var_os("HOME")
        {
            return PathBuf::from(home).join(".local/bin/beagle");
        }
        if let Some(home) = std::env::var_os("HOME") {
            let local_bin = PathBuf::from(home).join(".local/bin");
            if let Some(path_var) = std::env::var_os("PATH")
                && std::env::split_paths(&path_var).any(|d| d == local_bin)
            {
                return local_bin.join("beagle");
            }
        }
        PathBuf::from("/usr/local/bin/beagle")
    }
}

/// Creates a symlink (or AppImage `--cli` wrapper) at `target_link` pointing to `cli_bin`,
/// using direct filesystem writes when permitted or OS privilege elevation otherwise.
pub fn install_cli_link_direct(cli_bin: &Path, target_link: &Path) -> Result<(), String> {
    if let Some(parent) = target_link.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
    }
    if target_link.exists() || target_link.symlink_metadata().is_ok() {
        fs::remove_file(target_link)
            .map_err(|e| format!("failed replacing {}: {e}", target_link.display()))?;
    }

    #[cfg(target_os = "linux")]
    if let Some(appimage) = std::env::var_os("APPIMAGE") {
        use std::os::unix::fs::PermissionsExt;
        let script = format!(
            "#!/usr/bin/env sh\nexec {} --cli \"$@\"\n",
            shell_quote_posix(&appimage.to_string_lossy())
        );
        fs::write(target_link, script)
            .map_err(|e| format!("failed writing {}: {e}", target_link.display()))?;
        fs::set_permissions(target_link, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("failed chmod {}: {e}", target_link.display()))?;
        return Ok(());
    }

    std::os::unix::fs::symlink(cli_bin, target_link)
        .map_err(|e| format!("failed creating symlink {}: {e}", target_link.display()))
}

/// Installs the bundled `beagle` CLI onto `PATH` on a background thread (elevating only if needed).
pub fn spawn_install_cli_job(
    cli_bin: PathBuf,
    target_link: PathBuf,
    tx: Sender<JobUpdate>,
    ctx: egui::Context,
) {
    std::thread::spawn(move || {
        let send = move |upd: JobUpdate| {
            let _ = tx.send(upd);
            ctx.request_repaint();
        };

        // Try direct unprivileged install first (works for /opt/homebrew/bin, ~/.local/bin, or writable /usr/local/bin)
        let direct_ok = target_link.parent().is_some_and(|p| {
            dir_is_writable(p) || (!p.exists() && p.parent().is_some_and(dir_is_writable))
        });
        if direct_ok && install_cli_link_direct(&cli_bin, &target_link).is_ok() {
            send(JobUpdate::Finished {
                summary: format!("Installed 'beagle' CLI to {}", target_link.display()),
                detail: "Open a new terminal (or run `beagle --version`) to use it.".into(),
                passed: true,
            });
            return;
        }

        // Otherwise elevate cleanly via OS-native admin prompt
        #[cfg(target_os = "macos")]
        {
            let parent = target_link
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "/usr/local/bin".into());
            let sh = format!(
                "mkdir -p {} && ln -sf {} {}",
                shell_quote_posix(&parent),
                shell_quote_posix(&cli_bin.to_string_lossy()),
                shell_quote_posix(&target_link.to_string_lossy())
            );
            let script = format!(
                "do shell script \"{}\" with administrator privileges",
                applescript_escape(&sh)
            );
            match Command::new("osascript").arg("-e").arg(&script).output() {
                Ok(out) if out.status.success() => send(JobUpdate::Finished {
                    summary: format!("Installed 'beagle' CLI to {}", target_link.display()),
                    detail: "Run `beagle --version` in Terminal to verify.".into(),
                    passed: true,
                }),
                Ok(out) => send(JobUpdate::Failed(
                    String::from_utf8_lossy(&out.stderr).trim().to_string(),
                )),
                Err(e) => send(JobUpdate::Failed(format!(
                    "Failed to launch osascript: {e}"
                ))),
            }
        }

        #[cfg(target_os = "linux")]
        {
            let parent = target_link
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "/usr/local/bin".into());
            let sh = format!(
                "mkdir -p {} && ln -sf {} {}",
                shell_quote_posix(&parent),
                shell_quote_posix(&cli_bin.to_string_lossy()),
                shell_quote_posix(&target_link.to_string_lossy())
            );
            match Command::new("pkexec").arg("sh").arg("-c").arg(&sh).output() {
                Ok(out) if out.status.success() => send(JobUpdate::Finished {
                    summary: format!("Installed 'beagle' CLI to {}", target_link.display()),
                    detail: "Run `beagle --version` in a terminal to verify.".into(),
                    passed: true,
                }),
                Ok(out) => send(JobUpdate::Failed(
                    String::from_utf8_lossy(&out.stderr).trim().to_string(),
                )),
                Err(e) => send(JobUpdate::Failed(format!("Failed to launch pkexec: {e}"))),
            }
        }
    });
}
