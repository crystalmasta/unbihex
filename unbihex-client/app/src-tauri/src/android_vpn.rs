//! Android: the one owner of the client and its connect lock, shared by the app
//! and the quick settings tile. The tile starts the VPN service without an
//! activity; the service then calls [`Java_com_unbihex_vpn_NativeVpn_start`]
//! here, which builds the same start arguments as the app (`mobile_start`) and
//! runs the engine on the TUN the service hands over.
//!
//! Every start carries a generation from the service (`VpnLifecycle`): a stop or a
//! late answer only acts on the session it belongs to.
//!
//! By akurach (github.com/akurach), PR #51.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jni::JNIEnv;
use jni::objects::{JIntArray, JObject, JString, JValue};
use jni::sys::{jlong, jstring};
use once_cell::sync::OnceCell;
use tauri::Manager;
use unbihex_client_core::Client;

/// The client, the connect lock and the active session, created by whichever
/// comes first: the app's `setup` or a tile start.
pub struct Owner {
    pub client: Arc<Client>,
    pub op: Arc<tokio::sync::Mutex<()>>,
    dir: PathBuf,
    active: parking_lot::Mutex<Option<u64>>,
    app: parking_lot::Mutex<Option<tauri::AppHandle>>,
    /// The running VPN service, asked which app owns a connection (developer mode).
    service: parking_lot::Mutex<Option<(Arc<jni::JavaVM>, jni::objects::GlobalRef)>>,
}

static OWNER: OnceCell<Owner> = OnceCell::new();

/// The data directory as compared between the app and the tile.
fn canonical(dir: &Path) -> PathBuf {
    if let Err(e) = std::fs::create_dir_all(dir) {
        tracing::warn!("android: data directory {}: {e}", dir.display());
    }
    dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf())
}

/// The owner, created on first use for `dir`. A later caller with another
/// directory gets the existing owner (logged): the app must start either way.
pub fn owner(dir: &Path) -> unbihex_client_core::Result<&'static Owner> {
    let dir = canonical(dir);
    let owner = OWNER.get_or_try_init(|| -> unbihex_client_core::Result<_> {
        Ok(Owner {
            client: Arc::new(Client::open(&dir)?),
            op: Arc::new(tokio::sync::Mutex::new(())),
            dir: dir.clone(),
            active: parking_lot::Mutex::new(None),
            app: parking_lot::Mutex::new(None),
            service: parking_lot::Mutex::new(None),
        })
    })?;
    if owner.dir != dir {
        tracing::warn!(
            "android: data directory {} differs from {}",
            dir.display(),
            owner.dir.display()
        );
    }
    // The whitelist checks and the journal's owner lookup run with the owner: from
    // the app or a tile start.
    static WATCH: std::sync::Once = std::sync::Once::new();
    WATCH.call_once(|| {
        let journal = owner.client.controller.journal.clone();
        let lookup = ServiceOwners { journal: Arc::downgrade(&journal) };
        journal.set_owner_lookup(Arc::new(lookup));
        let client = owner.client.clone();
        tauri::async_runtime::spawn(async move { client.run_whitelist(whitelist_event).await });
    });
    Ok(owner)
}

/// The whitelist mode went on or off: through the app when it is there,
/// otherwise (a tile start) the running engine takes the new settings itself.
/// The notification follows by itself ([`Java_com_unbihex_vpn_NativeVpn_server`]).
fn whitelist_event(ev: unbihex_client_core::whitelist::WhitelistEvent) {
    let Some(owner) = OWNER.get() else {
        return;
    };
    if let Some(app) = owner.app.lock().clone() {
        super::whitelist_event(&app, ev);
        return;
    }
    if ev.reconnect {
        tauri::async_runtime::spawn(async move {
            let _op = owner.op.lock().await;
            if owner.client.controller.is_connected().await
                && let Err(e) = owner.client.reload().await
            {
                tracing::warn!("whitelist mode: {e}");
            }
        });
    }
}

/// `NativeVpn.netEvent`: 0 — another network (check now), 1 — the screen went
/// on (checks once a minute), 2 — it went off (every 5 minutes).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unbihex_vpn_NativeVpn_netEvent(
    _env: JNIEnv,
    _object: JObject,
    kind: jni::sys::jint,
) {
    let _ = std::panic::catch_unwind(|| {
        // Before the app or a tile start made the owner there is nothing to check.
        let Some(owner) = OWNER.get() else { return };
        let watch = &owner.client.whitelist;
        match kind {
            0 => watch.wake(),
            1 => watch.set_foreground(true),
            _ => watch.set_foreground(false),
        }
    });
}

/// `NativeVpn.networkChanged`: the default physical network and its DNS servers.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unbihex_vpn_NativeVpn_networkChanged(
    mut env: JNIEnv,
    _object: JObject,
    handle: jlong,
    dns: JString,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Ok(dns) = env.get_string(&dns) else { return };
        let dns: String = dns.into();
        match serde_json::from_str::<Vec<std::net::SocketAddr>>(&dns) {
            Ok(dns) => network_changed(handle, dns),
            Err(e) => tracing::warn!("android: network DNS: {e}"),
        }
    }));
}

/// Another physical network (Wi-Fi → mobile) or new DNS on it (issue #66): a
/// running VPN resolves its servers again through that DNS and hot-reloads, so
/// the TUN, the fake-IP table and open connections stay. Bursts of events settle
/// for 2 s and only the last one acts; a manual disconnect meanwhile wins.
fn network_changed(handle: i64, dns: Vec<std::net::SocketAddr>) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST: std::sync::Mutex<Option<(i64, Vec<std::net::SocketAddr>)>> =
        std::sync::Mutex::new(None);
    static TICKET: AtomicU64 = AtomicU64::new(0);
    {
        let Ok(mut last) = LAST.lock() else { return };
        let seen = last.replace((handle, dns.clone()));
        // The first report is the network the VPN starts on: its DNS is already in use.
        if seen.is_none() || seen.as_ref() == last.as_ref() {
            return;
        }
    }
    let ticket = TICKET.fetch_add(1, Ordering::SeqCst) + 1;
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let Some(owner) = OWNER.get() else { return };
        let _op = owner.op.lock().await;
        if TICKET.load(Ordering::SeqCst) != ticket
            || !owner.client.controller.is_connected().await
        {
            return;
        }
        match owner.client.controller.set_network_dns(&dns).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => {
                tracing::warn!("android: network change: {e}");
                return;
            }
        }
        match owner.client.reload().await {
            Ok(_) => tracing::info!("android: network changed, servers resolved again ({} DNS)", dns.len()),
            Err(e) => tracing::warn!("android: network change: reload: {e}"),
        }
        notify(owner);
    });
}

/// `NativeVpn.startProxy` (the tile, #55): the proxy without a VPN; null on
/// success, else the error for the user.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unbihex_vpn_NativeVpn_startProxy(
    mut env: JNIEnv,
    _object: JObject,
    dir: JString,
) -> jstring {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), String> {
        let dir: String = env.get_string(&dir).map_err(|e| e.to_string())?.into();
        let owner = owner(Path::new(&dir)).map_err(|e| e.to_string())?;
        if owner.dir != canonical(Path::new(&dir)) {
            return Err("папка данных плитки не совпадает с папкой приложения".into());
        }
        tauri::async_runtime::block_on(async {
            let _op = owner.op.lock().await;
            super::start_mobile_proxy(&owner.client).await.map_err(|e| e.to_string())
        })?;
        notify(owner);
        Ok(())
    }));
    let error = match result {
        Ok(Ok(())) => return std::ptr::null_mut(),
        Ok(Err(e)) => e,
        Err(_) => "ошибка запуска прокси".into(),
    };
    env.new_string(error).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// `NativeVpn.stopProxy`: the notification's or the tile's "Отключить". Only a
/// running proxy without a VPN is stopped.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unbihex_vpn_NativeVpn_stopProxy(mut env: JNIEnv, _object: JObject, dir: JString) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Ok(dir) = env.get_string(&dir) else { return };
        let dir: String = dir.into();
        let Ok(owner) = owner(Path::new(&dir)) else { return };
        tauri::async_runtime::block_on(async {
            let _op = owner.op.lock().await;
            let status = owner.client.controller.status().await;
            if status.info.is_some_and(|i| i.mode == "mobile_proxy") {
                owner.client.disconnect().await;
            }
        });
        notify(owner);
    }));
}

/// `NativeVpn.proxyOnly`: the settings say "no VPN, only the local proxy".
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unbihex_vpn_NativeVpn_proxyOnly(
    mut env: JNIEnv,
    _object: JObject,
    dir: JString,
) -> jni::sys::jboolean {
    let on = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let dir: String = env.get_string(&dir).ok()?.into();
        Some(owner(Path::new(&dir)).ok()?.client.settings().android_proxy_only)
    }))
    .ok()
    .flatten()
    .unwrap_or(false);
    u8::from(on)
}

/// Lets tile starts and external stops refresh the app's window.
pub fn attach(owner: &Owner, app: tauri::AppHandle) {
    *owner.app.lock() = Some(app);
}

fn notify(owner: &Owner) {
    if let Some(app) = owner.app.lock().clone() {
        super::notify(&app);
    }
}

/// Marks `generation` as the running session and stops it once the service
/// closes its end of the stop pipe.
pub fn activate(generation: u64, signal: std::fs::File) {
    if let Some(owner) = OWNER.get() {
        *owner.active.lock() = Some(generation);
    }
    watch_stop(signal, generation);
}

/// No session runs any more (the app disconnected).
pub fn clear() {
    if let Some(owner) = OWNER.get() {
        *owner.active.lock() = None;
        *owner.service.lock() = None;
    }
}

/// Developer mode: which app owns a connection, asked from the VPN service
/// (`ConnectivityManager.getConnectionOwnerUid` answers only the app running the
/// VPN). Straight through JNI, so it works without the app's window too. The first
/// failure of a run goes into the journal once, so a report says why names are missing.
struct ServiceOwners {
    journal: std::sync::Weak<unbihex_client_core::devlog::Journal>,
}

/// The current run's owner problem is in the journal already; reset per run.
static OWNERS_NOTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Connections asked about in the current run, and how many got a name.
static OWNERS_ASKED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static OWNERS_FOUND: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// Unanswered connections in a run before the journal says the system names none.
const OWNERS_SILENT: u32 = 10;

/// A new run: its own counts and its own note.
fn reset_owner_notes() {
    use std::sync::atomic::Ordering::Relaxed;
    OWNERS_NOTED.store(false, Relaxed);
    OWNERS_ASKED.store(0, Relaxed);
    OWNERS_FOUND.store(0, Relaxed);
}

impl unbihex_client_core::devlog::OwnerLookup for ServiceOwners {
    fn owners(&self, queries: &[unbihex_client_core::devlog::OwnerQuery]) -> Vec<Option<String>> {
        use std::sync::atomic::Ordering::Relaxed;
        let (names, uids, mut problem) = match ask_service(queries) {
            // Between runs: not a miss, nothing to count.
            Ok(None) => return vec![None; queries.len()],
            Ok(Some((names, _, error))) if names.len() != queries.len() => (
                Vec::new(),
                Vec::new(),
                Some(error.unwrap_or_else(|| "неверный ответ VPN-сервиса".into())),
            ),
            Ok(Some(answer)) => answer,
            Err(e) => (Vec::new(), Vec::new(), Some(e)),
        };
        if !names.is_empty() {
            let found = names.iter().filter(|n| n.is_some()).count() as u32;
            let before = OWNERS_ASKED.fetch_add(queries.len() as u32, Relaxed);
            let found = OWNERS_FOUND.fetch_add(found, Relaxed) + found;
            // Silent misses: say so once enough of them pile up, with one example.
            if problem.is_none() && found == 0 && before + queries.len() as u32 >= OWNERS_SILENT {
                let q = &queries[0];
                let dst = q.dst.map_or_else(|| "?".to_owned(), |d| d.to_string());
                let answer = match uids.first() {
                    Some(uid) if *uid >= 0 => format!("uid {uid}, но имя приложения не найдено"),
                    Some(uid) => format!("uid {uid}"),
                    None => "без uid".to_owned(),
                };
                problem = Some(format!(
                    "система не назвала владельца ни одного из {} соединений, например {} {} → {dst}: {answer}",
                    before + queries.len() as u32,
                    if q.udp { "udp" } else { "tcp" },
                    q.src,
                ));
            }
        }
        if let Some(problem) = problem
            && !OWNERS_NOTED.swap(true, std::sync::atomic::Ordering::Relaxed)
            && let Some(journal) = self.journal.upgrade()
        {
            journal.note("journal", &format!("Приложение соединения не определяется: {problem}"));
        }
        if names.len() == queries.len() { names } else { vec![None; queries.len()] }
    }
}

/// Names, the system's uids and the first problem, one name and uid per query.
type ServiceAnswer = (Vec<Option<String>>, Vec<i32>, Option<String>);

/// The service's answer: one name (or `None`) and the system's uid per query, and
/// its first problem; `None` while no VPN service is attached.
fn ask_service(
    queries: &[unbihex_client_core::devlog::OwnerQuery],
) -> Result<Option<ServiceAnswer>, String> {
    #[derive(serde::Deserialize)]
    struct Answer {
        names: Vec<Option<String>>,
        #[serde(default)]
        uids: Vec<i32>,
        #[serde(default)]
        error: Option<String>,
    }
    let Some((vm, service)) = OWNER.get().and_then(|o| o.service.lock().clone()) else {
        return Ok(None);
    };
    let items = serde_json::to_string(queries).map_err(|e| e.to_string())?;
    let mut env = vm.attach_current_thread_permanently().map_err(|e| e.to_string())?;
    let answer = (|| -> jni::errors::Result<String> {
        let items = JObject::from(env.new_string(items)?);
        let out = env
            .call_method(
                service.as_obj(),
                "connectionOwnersFromNative",
                "(Ljava/lang/String;)Ljava/lang/String;",
                &[JValue::Object(&items)],
            )?
            .l()?;
        Ok(env.get_string(&JString::from(out))?.into())
    })();
    let answer = answer.map_err(|e| {
        let _ = env.exception_clear();
        format!("вызов VPN-сервиса: {e}")
    })?;
    let answer: Answer = serde_json::from_str(&answer).map_err(|e| e.to_string())?;
    Ok(Some((answer.names, answer.uids, answer.error)))
}

/// The VPN service closes its end of the stop pipe when the VPN goes away without
/// us (the notification's "Отключить", the tile, another VPN, Settings).
fn watch_stop(mut signal: std::fs::File, generation: u64) {
    tauri::async_runtime::spawn_blocking(move || {
        use std::io::Read;
        let _ = signal.read(&mut [0u8; 1]); // EOF once the service closes its end
        stop(generation);
    });
}

fn stop(generation: u64) {
    let Some(owner) = OWNER.get() else {
        return;
    };
    tauri::async_runtime::block_on(async {
        let _op = owner.op.lock().await;
        if super::android_generation_matches(*owner.active.lock(), generation) {
            tracing::info!("the VPN was switched off outside the app");
            *owner.active.lock() = None;
            *owner.service.lock() = None;
            owner.client.disconnect().await;
            notify(owner);
            // Swiped away earlier: nothing keeps the process any more.
            if let Some(app) = owner.app.lock().clone()
                && app.get_webview_window("main").is_none()
            {
                app.exit(0);
            }
        }
    });
}

/// Asks the service whether `generation` is still the session it wants.
fn current(env: &mut JNIEnv, service: &JObject, generation: jlong) -> Result<bool, String> {
    env.call_method(
        service,
        "isGenerationCurrent",
        "(J)Z",
        &[JValue::Long(generation)],
    )
    .and_then(|v| v.z())
    .map_err(|e| e.to_string())
}

fn start(
    env: &mut JNIEnv,
    dir: JString,
    service: JObject,
    generation: jlong,
    dns: JString,
) -> Result<(), String> {
    if generation <= 0 {
        return Err("неверное поколение VPN".into());
    }
    let dir: String = env.get_string(&dir).map_err(|e| e.to_string())?.into();
    let dns: String = env.get_string(&dns).map_err(|e| e.to_string())?.into();
    let dns: Vec<std::net::SocketAddr> = serde_json::from_str(&dns).map_err(|e| e.to_string())?;
    let owner = owner(Path::new(&dir)).map_err(|e| e.to_string())?;
    // Only the tile start is refused: its settings would come from another place.
    if owner.dir != canonical(Path::new(&dir)) {
        return Err("папка данных плитки не совпадает с папкой приложения".into());
    }
    tauri::async_runtime::block_on(async {
        let _op = owner.op.lock().await;
        if owner.client.controller.is_connected().await {
            return Err("VPN уже подключён".into());
        }
        let super::MobileStart {
            servers,
            settings,
            geo,
            args,
        } = super::mobile_start(&owner.client).map_err(|e| e.to_string())?;
        if !current(env, &service, generation)? {
            return Err("запуск VPN отменён".into());
        }
        let json = env
            .new_string(serde_json::to_string(&args).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        let json = JObject::from(json);
        let array = env
            .call_method(
                &service,
                "establishFromNative",
                "(JLjava/lang/String;)[I",
                &[JValue::Long(generation), JValue::Object(&json)],
            )
            .and_then(|v| v.l())
            .map_err(|e| e.to_string())?;
        if array.is_null() {
            return Err("VPN-сервис не создал интерфейс".into());
        }
        let array = JIntArray::from(array);
        let len = env.get_array_length(&array).map_err(|e| e.to_string())?;
        if len != 2 {
            return Err("неверный ответ VPN-сервиса".into());
        }
        let mut fds = [-1; 2];
        env.get_int_array_region(&array, 0, &mut fds)
            .map_err(|e| e.to_string())?;
        // Each nonnegative descriptor is adopted even when the answer is malformed,
        // so none leaks.
        let tun = (fds[0] >= 0).then(|| {
            // SAFETY: the VPN service detached this descriptor for us; nothing else owns it.
            unsafe { OwnedFd::from_raw_fd(fds[0]) }
        });
        let signal = (fds[1] >= 0 && fds[1] != fds[0]).then(|| {
            // SAFETY: as above, a detached descriptor distinct from the TUN one.
            unsafe { OwnedFd::from_raw_fd(fds[1]) }
        });
        let tun = tun.ok_or("VPN-сервис не вернул TUN")?;
        let signal = signal.ok_or("VPN-сервис не вернул stop pipe")?;
        // Before the engine starts: its first connections already ask for owners.
        if let (Ok(vm), Ok(service)) = (env.get_java_vm(), env.new_global_ref(&service)) {
            *owner.service.lock() = Some((Arc::new(vm), service));
            reset_owner_notes();
        }
        if let Err(e) = owner
            .client
            .controller
            .connect_tun_fd_with_dns(&servers, &settings, &geo, tun.as_raw_fd(), None, &dns)
            .await
        {
            *owner.service.lock() = None;
            return Err(e.to_string());
        }
        if !current(env, &service, generation).unwrap_or(false) {
            *owner.service.lock() = None;
            owner.client.disconnect().await;
            return Err("запуск VPN отменён".into());
        }
        activate(generation as u64, signal.into());
        notify(owner);
        Ok(())
    })
}

/// `NativeVpn.start`: null on success, else the error for the user.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unbihex_vpn_NativeVpn_start(
    mut env: JNIEnv,
    _object: JObject,
    dir: JString,
    service: JObject,
    generation: jlong,
    dns: JString,
) -> jstring {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        start(&mut env, dir, service, generation, dns)
    }));
    let error = match result {
        Ok(Ok(())) => return std::ptr::null_mut(),
        Ok(Err(e)) => e,
        Err(_) => "ошибка запуска VPN".into(),
    };
    let _ = env.exception_clear();
    match env.new_string(error) {
        Ok(s) => s.into_raw(),
        Err(_) => {
            // Allocation may already have raised OutOfMemoryError. Preserve it;
            // null is only success when no Java exception is pending.
            if !env.exception_check().unwrap_or(true)
                && env
                    .throw_new("java/lang/RuntimeException", "VPN start failed")
                    .is_err()
                && !env.exception_check().unwrap_or(true)
            {
                env.fatal_error("Cannot report VPN start failure");
            }
            std::ptr::null_mut()
        }
    }
}

/// Refreshes the tile when its label changes: another server selected, or
/// auto-select moved on. Runs with the window's status polls; the tile also
/// asks for the label itself each time the quick settings open.
pub async fn follow_tile_label(app: &tauri::AppHandle, client: &Client) {
    use tauri_plugin_unbihex_vpn::UnbihexVpnExt;
    static LAST: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
    let label = client.tile_label().await;
    {
        let Ok(mut last) = LAST.lock() else { return };
        if *last == label {
            return;
        }
        *last = label;
    }
    let handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        if let Err(e) = handle.unbihex_vpn().refresh_tile() {
            tracing::debug!("android: tile refresh: {e}");
        }
    });
}

/// `NativeVpn.label`: the quick settings tile's label (`Client::tile_label`).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unbihex_vpn_NativeVpn_label(
    mut env: JNIEnv,
    _object: JObject,
    dir: JString,
) -> jstring {
    let label = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let dir: String = env.get_string(&dir).ok()?.into();
        let owner = owner(Path::new(&dir)).ok()?;
        Some(tauri::async_runtime::block_on(owner.client.tile_label()))
    }))
    .ok()
    .flatten()
    .unwrap_or_else(|| "Unbihex".into());
    let _ = env.exception_clear();
    env.new_string(label).map_or(std::ptr::null_mut(), |s| s.into_raw())
}

/// `NativeVpn.server`: the notification's line, the server in use (with
/// auto-select, the one the balancer picked now) and "Белые списки" in front
/// while that mode is on; empty when nothing runs.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unbihex_vpn_NativeVpn_server(
    mut env: JNIEnv,
    _object: JObject,
    dir: JString,
) -> jstring {
    let name = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let dir: String = env.get_string(&dir).ok()?.into();
        let owner = owner(Path::new(&dir)).ok()?;
        tauri::async_runtime::block_on(owner.client.notification_text())
    }))
    .ok()
    .flatten()
    .unwrap_or_default();
    let _ = env.exception_clear();
    env.new_string(name).map_or(std::ptr::null_mut(), |s| s.into_raw())
}

/// `NativeVpn.details`: the notification's second line (ping and traffic);
/// empty when nothing runs.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unbihex_vpn_NativeVpn_details(
    mut env: JNIEnv,
    _object: JObject,
    dir: JString,
) -> jstring {
    let text = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let dir: String = env.get_string(&dir).ok()?.into();
        let owner = owner(Path::new(&dir)).ok()?;
        tauri::async_runtime::block_on(owner.client.notification_details())
    }))
    .ok()
    .flatten()
    .unwrap_or_default();
    let _ = env.exception_clear();
    env.new_string(text).map_or(std::ptr::null_mut(), |s| s.into_raw())
}

/// `NativeVpn.attach`: the app's own start hands over the VPN service right after
/// it builds the TUN, before the engine starts, so connection owners are asked
/// from it (the tile's start keeps it in [`start`]).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unbihex_vpn_NativeVpn_attach(
    mut env: JNIEnv,
    _object: JObject,
    dir: JString,
    service: JObject,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Ok(dir) = env.get_string(&dir).map(String::from) else { return };
        let Ok(owner) = owner(Path::new(&dir)) else { return };
        if let (Ok(vm), Ok(service)) = (env.get_java_vm(), env.new_global_ref(&service)) {
            *owner.service.lock() = Some((Arc::new(vm), service));
            reset_owner_notes();
        }
    }));
    let _ = env.exception_clear();
}

/// `NativeVpn.stop`: stops `generation` if it is still the running session.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unbihex_vpn_NativeVpn_stop(
    env: JNIEnv,
    _object: JObject,
    generation: jlong,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| stop(generation as u64)));
    let _ = env.exception_clear();
}
