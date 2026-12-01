// "Режим разработчика" in the "Общие" tab: shown only with the mode on, with the
// report folder (both change outside the form, so they follow every render).
import { $ } from "../../shared/lib/index.js";
import { store } from "../../shared/model/index.js";
import { currentSettingsTab, showSettingsTab } from "../../widgets/settings-tabs/index.js";
import { renderAdvancedTab } from "./advanced.js";

export function renderDevSettings() {
  const S = store.S;
  const s = S.data.settings;
  $("#dev-settings").hidden = !s.dev_mode;
  renderAdvancedTab();
  // The "Расширенные" tab goes with the mode: leave it when the mode is off.
  if (!s.dev_mode && currentSettingsTab() === "advanced") showSettingsTab("general");
  const sep = S.platform === "windows" ? "\\" : "/";
  $("#report-dir").textContent = s.report_dir
    ? `Отчёты пишутся в: ${s.report_dir}`
    : `Отчёты пишутся в папку приложения: ${S.data_dir}${sep}reports`;
  $("#report-dir-reset").hidden = !s.report_dir;
}
