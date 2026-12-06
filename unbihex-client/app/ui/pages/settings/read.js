import { $, $$ } from "../../shared/lib/index.js";
import { store } from "../../shared/model/index.js";
import { ADV_FIELDS } from "./advanced-fields.js";
import { probeValue } from "../../entities/settings/index.js";

const num = (v) => (String(v).trim() === "" ? NaN : Number(v));

// The "Расширенные" tab's values as the form holds them (a blank number stays
// NaN, so it is told from a zero and refused before saving).
function readAdvanced(f) {
  const advanced = {};
  for (const x of ADV_FIELDS) {
    const el = f[`adv_${x.key}`];
    advanced[x.key] = x.text ? el.value.trim() : num(el.value);
  }
  const mark = f.default_mark.value.trim();
  return {
    advanced,
    tun_name: f.tun_name.value.trim(),
    tun_routes: f.tun_routes.checked,
    default_interface: f.default_interface.value.trim() || null,
    default_mark: mark === "" ? null : Number(mark),
    config_patch: f.config_patch.value.trim(),
  };
}

// The probe address: the chosen preset or the typed one; no fallback is "".
function readProbe(f) {
  return {
    probe_url: probeValue(f.probe_choice.value, f.probe_custom.value),
    probe_url_fallback: probeValue(f.probe_fallback_choice.value, f.probe_fallback_custom.value),
  };
}

// The settings to save: the saved ones with the form's values over them.
export function readSettings() {
  return { ...store.S.data.settings, ...formSettings() };
}

// The settings the form holds (without what it does not show).
export function formSettings() {
  const f = $("#settings-form");
  const lines = (t) => t.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
  const port = (v, d) => {
    const n = parseInt(v, 10);
    return n > 0 && n < 65536 ? n : d;
  };
  return {
    proxy_list: lines(f.proxy_list.value),
    direct_list: lines(f.direct_list.value),
    private_names: lines(f.private_names.value),
    block_list: lines(f.block_list.value),
    socks_port: port(f.socks_port.value, 10808),
    http_port: port(f.http_port.value, 10809),
    allow_lan: f.allow_lan.checked,
    android_proxy_only: f.android_proxy_only.checked,
    android_proxy_auth: f.android_proxy_auth.checked,
    lan_username: f.lan_username.value,
    lan_password: f.lan_password.value,
    dns_upstream: f.dns_upstream.value.split(/[\s,;]+/).filter(Boolean),
    dns_direct: f.dns_direct.value.split(/[\s,;]+/).filter(Boolean),
    mtu: Math.min(9000, Math.max(1280, parseInt(f.mtu.value, 10) || 1500)),
    max_chain: parseInt(f.max_chain.value, 10) || 2,
    mux: f.udp_mux.checked,
    user_agent: f.user_agent.value.trim(),
    auto_select: f.auto_select.value,
    auto_template: f.auto_template.value || null,
    auto_threshold_ms: Math.min(60000, Math.max(0, parseInt(f.auto_threshold_ms.value, 10) || 0)),
    whitelist_mode: f.whitelist_mode.value,
    whitelist_template: f.whitelist_template.value || null,
    whitelist_servers_template: f.whitelist_servers_template.value || null,
    whitelist_routing: f.whitelist_routing.value || null,
    whitelist_allowed: lines(f.whitelist_allowed.value),
    whitelist_blocked: lines(f.whitelist_blocked.value),
    report_keep: Math.min(100, Math.max(1, parseInt(f.report_keep.value, 10) || 10)),
    send_hwid: f.send_hwid.checked,
    device_name: f.device_name.value.trim(),
    auto_start: f.auto_start.checked,
    auto_start_admin: f.auto_start_admin.checked,
    auto_start_show_window: f.auto_start_show_window.checked,
    auto_connect: f.auto_connect.checked,
    check_updates: f.check_updates.checked,
    android_notification: f.android_notification.checked,
    android_apps_mode: f.android_apps_mode.value,
    tls_fingerprint: f.tls_fingerprint.value,
    log_level: f.log_level.value,
    geosite_url: f.geosite_url.value.trim(),
    geoip_url: f.geoip_url.value.trim(),
    geo_srs_url: f.geo_srs_url.value.trim(),
    geo_auto_update: f.geo_auto_update.checked,
    adblock: f.adblock.checked,
    adblock_lists: [
      ...$$("#adblock-presets input:checked").map((i) => i.dataset.url),
      ...lines(f.adblock_custom.value),
    ],
    fragment_preset: f.fragment_preset.value,
    fragment_length: f.fragment_length.value.trim() || "100-200",
    fragment_interval: f.fragment_interval.value.trim() || "10-20",
    fragment_sni: f.fragment_sni.checked,
    ...readProbe(f),
    ...readAdvanced(f),
  };
}
