// SPDX-License-Identifier: MIT OR Apache-2.0

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

use crate::{boot, Options};

const NAME: &str = "IronWall";

static DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

pub fn start() -> anyhow::Result<()> {
    let dir = std::env::args_os()
        .skip_while(|arg| arg != "--data-dir")
        .nth(1)
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("IRONWALL_DATA").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\IronWall"));
    let _ = DATA_DIR.set(dir);
    service_dispatcher::start(NAME, ffi_service_main).map_err(|err| anyhow::anyhow!("{err}"))
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(err) = run_service() {
        tracing::error!(error = %err, "Windows service failed");
    }
}

fn run_service() -> anyhow::Result<()> {
    let cancel = tokio_util::sync::CancellationToken::new();
    let cancel_for_handler = cancel.clone();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            cancel_for_handler.cancel();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status = service_control_handler::register(NAME, handler)?;
    status.set_service_status(status_of(ServiceState::Running))?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let data_dir = DATA_DIR
        .get()
        .cloned()
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\IronWall"));
    let result = runtime.block_on(async {
        let running = boot(Options {
            data_dir,
            bind: None,
            tls: None,
        })
        .await?;
        cancel.cancelled().await;
        running.shutdown().await;
        Ok::<(), anyhow::Error>(())
    });
    status.set_service_status(status_of(ServiceState::Stopped))?;
    result
}

fn status_of(state: ServiceState) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: ServiceControlAccept::STOP,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::from_secs(0),
        process_id: None,
    }
}
