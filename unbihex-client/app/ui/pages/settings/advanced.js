// "Расширенные" tab (developer mode): fill, read, per-field defaults, the config
// patch preview and the reset of the whole tab.
import { $ } from "../../shared/lib/index.js";
import { patchWarnings, previewConfig } from "../../shared/api/index.js";
import { store } from "../../shared/model/index.js";
import { toast } from "../../shared/ui/index.js";
import { ADV_FIELDS, TOP_FIELDS, advancedDefaults, advancedSettingsProblem, isAdvDefault, patchProblem } from "./advanced-fields.js";
import { checkSettingsDirty } from "./dirty.js";
import { readSettings } from "./read.js";
import { showSettingsTab } from "../../widgets/settings-tabs/index.js";

export function fillAdvanced(s) {
  const f = $("#settings-form");
  const adv = s.advanced || {};
  for (const x of ADV_FIELDS) f[`adv_${x.key}`].value = adv[x.key] ?? x.def;
  f.tun_name.value = s.tun_name || "";
  f.tun_routes.checked = s.tun_routes !== false;
  f.default_interface.value = s.default_interface || "";
  f.default_mark.value = s.default_mark ?? "";
  f.config_patch.value = s.config_patch || "";
  $("#adv-net-now").textContent = `Сейчас: MTU ${s.mtu}; DNS (удалённый): ${(s.dns_upstream || []).join(", ") || "по умолчанию"}${
    (s.dns_direct || []).length ? `; DNS (домашний): ${s.dns_direct.join(", ")}` : ""
  }.`;
  $("#adv-geo-urls").textContent = `Правила .srs: ${s.geo_srs_url || "—"} · geosite.dat: ${s.geosite_url || "—"} · geoip.dat: ${s.geoip_url || "—"}`;
  showPatchStatus();
  hidePreview();
  markChangedAdvanced();
}

// Fields that differ from their defaults stand out (yellow on the dark theme).
export function markChangedAdvanced() {
    const f = $("#settings-form");

    // 1. Handle ADV_FIELDS
    for (const { key, def } of ADV_FIELDS) {
        const input = f[`adv_${key}`];
        if (!input) continue;

        const raw = input.value;
        const isDefault = isAdvDefault(def, raw);

        if (!isDefault) {
            input.closest(".adv-field").classList.add("adv-changed");
        } else {
            input.closest(".adv-field").classList.remove("adv-changed");
        }
    }

    // 2. Handle TOP_FIELDS
    for (const { key, def } of TOP_FIELDS) {
        const input = f[key];

        if (!input) continue;

        if (key === "tun_routes") {
            // Checkbox handling
            const isChecked = input.checked;
            const isDefault = isAdvDefault(def, isChecked);
            if (!isDefault) {
                input.closest(".adv-field").classList.add("adv-changed");
            } else {
                input.closest(".adv-field").classList.remove("adv-changed");
            }
        } else {
            // Other fields
            const raw = input.value;
            const isDefault = isAdvDefault(def, raw);
            if (!isDefault) {
                input.closest(".adv-field").classList.add("adv-changed");
            } else {
                input.closest(".adv-field").classList.remove("adv-changed");
            }
        }
    }

    // 3. Handle config_patch textarea
    const configPatch = f.config_patch;
    if (configPatch) {
        const patchValue = configPatch.value.trim();
        if (patchValue !== "") {
            configPatch.classList.add("adv-changed");
        } else {
            configPatch.classList.remove("adv-changed");
        }
    }
}

// The tab is for developer mode only.
export function renderAdvancedTab() {
  const on = Boolean(store.S && store.S.data.settings.dev_mode);
  $("#tab-advanced").hidden = !on;
  if (!on) hidePreview();
}

function showPatchStatus() {
  const f = $("#settings-form");
  const p = patchProblem(f.config_patch.value);
  const el = $("#patch-status");
  el.textContent = p || (f.config_patch.value.trim() ? "JSON разобран; ядро проверит итог при сохранении." : "Патча нет.");
  el.style.color = p ? "var(--bad)" : "";
}

// A changed patch that weakens the config is saved only after the user confirms
// the list of what it weakens. Resolves to true when saving may go on.
export async function confirmWeakPatch(settings) {
  const S = store.S;
  const el = $("#patch-warnings");
  const saved = (S.data.settings.config_patch || "").trim();
  const patch = (settings.config_patch || "").trim();
  el.hidden = true;
  el.textContent = "";
  if (!S.data.settings.dev_mode || !patch || patch === saved) return true;
  let warnings;
  try {
    warnings = await patchWarnings(settings);
  } catch (e) {
    toast(String(e), "error");
    return false;
  }
  if (!warnings.length) return true;
  el.textContent = warnings.join("\n");
  el.style.whiteSpace = "pre-line";
  el.hidden = false;
  return confirm(`${warnings.join("\n")}\n\nСохранить патч всё равно?`);
}

function hidePreview() {
  $("#patch-result").hidden = true;
  $("#patch-result").textContent = "";
  $("#patch-hide").hidden = true;
}

async function showPreview(btn) {
  const problem = advancedSettingsProblem({ ...readSettings() });
  if (problem) {
    toast(problem, "error");
    return;
  }
  btn.disabled = true;
  try {
    const text = await previewConfig(readSettings());
    const out = $("#patch-result");
    out.textContent = text;
    out.hidden = false;
    $("#patch-hide").hidden = false;
  } catch (e) {
    hidePreview();
    toast(String(e), "error");
  } finally {
    btn.disabled = false;
  }
}

// One field back to its default (the form only: "Сохранить" applies it).
function resetField(key) {
  const f = $("#settings-form");
  if (key === "config_patch") f.config_patch.value = "";
  else if (key === "tun_routes") f.tun_routes.checked = TOP_FIELDS.find((x) => x.key === key).def;
  else if (TOP_FIELDS.some((x) => x.key === key)) f[key].value = TOP_FIELDS.find((x) => x.key === key).def ?? "";
  else f[`adv_${key}`].value = ADV_FIELDS.find((x) => x.key === key).def;
  showPatchStatus();
  markChangedAdvanced();
  checkSettingsDirty();
}

function resetAll() {
  const connected = store.S.status.connected ? " Подключение перезапустится после сохранения." : "";
  if (!confirm(`Сбросить все поля вкладки «Расширенные» (лимиты, туннель, автовыбор, детектор, базы, переопределения конфига) к значениям по умолчанию?${connected}`)) return;
  fillAdvanced({ ...store.S.data.settings, ...advancedDefaults() });
  checkSettingsDirty();
  toast("Раздел сброшен в форме: нажмите «Сохранить»");
}

export function initAdvanced() {
  const f = $("#settings-form");
  $("#view-settings").addEventListener("click", (e) => {
    const r = e.target.closest("[data-adv-reset]");
    if (r) resetField(r.dataset.advReset);
    const g = e.target.closest("[data-tab-goto]");
    if (g) showSettingsTab(g.dataset.tabGoto);
  });
  f.config_patch.addEventListener("input", showPatchStatus);
  $("#view-settings").addEventListener("input", (e) => {
    if (e.target.closest("[data-tab=advanced]")) markChangedAdvanced();
  });
  $("#patch-preview").addEventListener("click", (e) => showPreview(e.currentTarget));
  $("#patch-hide").addEventListener("click", hidePreview);
  $("#adv-reset-all").addEventListener("click", resetAll);
}
