use serde::de::DeserializeOwned;
use tauri::plugin::{PluginApi, PluginHandle};
use tauri::{AppHandle, Runtime};

use crate::models::*;

#[cfg(target_os = "ios")]
tauri::ios_plugin_binding!(init_plugin_unbihex_vpn);

pub fn init<R: Runtime, C: DeserializeOwned>(
    _app: &AppHandle<R>,
    api: PluginApi<R, C>,
) -> crate::Result<UnbihexVpn<R>> {
    #[cfg(target_os = "android")]
    let handle = api.register_android_plugin("com.unbihex.vpn", "VpnPlugin")?;
    #[cfg(target_os = "ios")]
    let handle = api.register_ios_plugin(init_plugin_unbihex_vpn)?;
    Ok(UnbihexVpn(handle))
}

/// Bridge to the native VPN service. Calls block until the OS answers (the
/// first `start` waits for the user to allow the VPN), so run them off the
/// async runtime with `spawn_blocking`.
pub struct UnbihexVpn<R: Runtime>(PluginHandle<R>);

impl<R: Runtime> UnbihexVpn<R> {
    /// Asks for VPN permission if needed and brings the tunnel up.
    pub fn start(&self, args: StartArgs) -> crate::Result<StartResponse> {
        self.0.run_mobile_plugin("start", args).map_err(Into::into)
    }

    #[cfg(target_os = "android")]
    pub fn mark_connected(&self, generation: u64) -> crate::Result<()> {
        self.0
            .run_mobile_plugin::<serde_json::Value>(
                "markConnected",
                serde_json::json!({"generation": generation}),
            )
            .map(|_| ())
            .map_err(Into::into)
    }

    #[cfg(target_os = "android")]
    pub fn stop_generation(&self, generation: u64) -> crate::Result<()> {
        self.0
            .run_mobile_plugin::<serde_json::Value>(
                "stop",
                serde_json::json!({"generation": generation}),
            )
            .map(|_| ())
            .map_err(Into::into)
    }

    /// Android: apps with a launcher entry, for choosing which use the VPN.
    #[cfg(target_os = "android")]
    pub fn list_apps(&self) -> crate::Result<AppsResponse> {
        self.0.run_mobile_plugin("listApps", ()).map_err(Into::into)
    }

    /// Android: the quick settings tile reads its label (the server) again.
    #[cfg(target_os = "android")]
    pub fn refresh_tile(&self) -> crate::Result<()> {
        self.0
            .run_mobile_plugin::<serde_json::Value>("refreshTile", ())
            .map(|_| ())
            .map_err(Into::into)
    }

    /// Android: `text` as the file `name` into the share sheet.
    #[cfg(target_os = "android")]
    pub fn share_text(&self, name: &str, text: &str) -> crate::Result<()> {
        self.0
            .run_mobile_plugin::<serde_json::Value>(
                "shareText",
                serde_json::json!({"name": name, "text": text}),
            )
            .map(|_| ())
            .map_err(Into::into)
    }

    /// Android: the folder for a downloaded update (the cache's `updates/`, the
    /// only one the installer is given access to).
    #[cfg(target_os = "android")]
    pub fn update_dir(&self) -> crate::Result<String> {
        #[derive(serde::Deserialize)]
        struct Dir {
            path: String,
        }
        self.0
            .run_mobile_plugin::<Dir>("updateDir", ())
            .map(|d| d.path)
            .map_err(Into::into)
    }

    /// Android: opens the system installer for a verified APK in [`Self::update_dir`];
    /// without the "install unknown apps" permission, its settings page and an
    /// error that says what to do.
    #[cfg(target_os = "android")]
    pub fn install_apk(&self, path: &str) -> crate::Result<()> {
        self.0
            .run_mobile_plugin::<serde_json::Value>("installApk", serde_json::json!({"path": path}))
            .map(|_| ())
            .map_err(Into::into)
    }

    /// Android (developer mode): the system folder picker (Storage Access
    /// Framework); the chosen tree's URI with a persisted permission, `None`
    /// when cancelled.
    #[cfg(target_os = "android")]
    pub fn pick_folder(&self) -> crate::Result<Option<String>> {
        #[derive(serde::Deserialize)]
        struct Picked {
            uri: Option<String>,
        }
        self.0
            .run_mobile_plugin::<Picked>("pickFolder", ())
            .map(|p| p.uri)
            .map_err(Into::into)
    }

    /// Android, the proxy without a VPN (#55): shows or removes its foreground
    /// notification (`text` names the port and server).
    #[cfg(target_os = "android")]
    pub fn proxy_service(&self, active: bool, text: &str) -> crate::Result<()> {
        self.0
            .run_mobile_plugin::<serde_json::Value>(
                "proxyService",
                serde_json::json!({ "active": active, "text": text }),
            )
            .map(|_| ())
            .map_err(Into::into)
    }

    /// Android: scans a QR code with the camera; `None` when cancelled (issue #85).
    #[cfg(target_os = "android")]
    pub fn scan_qr(&self) -> crate::Result<Option<String>> {
        #[derive(serde::Deserialize)]
        struct Scanned {
            text: Option<String>,
        }
        self.0
            .run_mobile_plugin::<Scanned>("scanQr", ())
            .map(|s| s.text)
            .map_err(Into::into)
    }

    /// Android (developer mode): copies the report file `path` into the tree
    /// `uri` and deletes the tree's oldest `unbihex-report-*.jsonl` beyond `keep`.
    #[cfg(target_os = "android")]
    pub fn export_report(&self, uri: &str, path: &str, keep: u32) -> crate::Result<()> {
        self.0
            .run_mobile_plugin::<serde_json::Value>(
                "exportReport",
                serde_json::json!({"uri": uri, "path": path, "keep": keep}),
            )
            .map(|_| ())
            .map_err(Into::into)
    }

    /// Brings the tunnel down.
    pub fn stop(&self) -> crate::Result<()> {
        #[cfg(target_os = "android")]
        let args = serde_json::json!({});
        #[cfg(not(target_os = "android"))]
        let args = ();
        self.0
            .run_mobile_plugin::<serde_json::Value>("stop", args)
            .map(|_| ())
            .map_err(Into::into)
    }

    /// Android: the pipe that signals activity resumes (see [`UiSignalResponse`]).
    pub fn ui_signal(&self) -> crate::Result<UiSignalResponse> {
        self.0.run_mobile_plugin("uiSignal", ()).map_err(Into::into)
    }

    /// Current OS-level VPN state.
    pub fn status(&self) -> crate::Result<StatusResponse> {
        self.0.run_mobile_plugin("status", ()).map_err(Into::into)
    }
}
