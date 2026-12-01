// "Проверка связи" (the "Подключение" tab): the address server tests and the
// auto-select checks request, a ready choice or the user's own, and a fallback.
import { $ } from "../../shared/lib/index.js";
import { CUSTOM_PROBE, probeChoice } from "../../entities/settings/index.js";

function fillOne(select, custom, row, url) {
  const choice = probeChoice(url);
  select.value = choice;
  custom.value = choice === CUSTOM_PROBE ? url : "";
  row.hidden = choice !== CUSTOM_PROBE;
}

export function fillProbe(s) {
  const f = $("#settings-form");
  fillOne(f.probe_choice, f.probe_custom, $("#probe-custom-row"), s.probe_url || "");
  const fb = (s.probe_url_fallback || "").trim();
  if (!fb) {
    f.probe_fallback_choice.value = "";
    f.probe_fallback_custom.value = "";
    $("#probe-fb-custom-row").hidden = true;
  } else {
    fillOne(f.probe_fallback_choice, f.probe_fallback_custom, $("#probe-fb-custom-row"), fb);
  }
}

export function initProbe() {
  const f = $("#settings-form");
  f.probe_choice.addEventListener("change", (e) => {
    $("#probe-custom-row").hidden = e.target.value !== CUSTOM_PROBE;
    if (!$("#probe-custom-row").hidden) f.probe_custom.focus();
  });
  f.probe_fallback_choice.addEventListener("change", (e) => {
    $("#probe-fb-custom-row").hidden = e.target.value !== CUSTOM_PROBE;
    if (!$("#probe-fb-custom-row").hidden) f.probe_fallback_custom.focus();
  });
}
