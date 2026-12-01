// "Маршрутизация" tab: used rule categories (.srs) and the full .dat fallback.
import { $, fmtAgo } from "../../shared/lib/index.js";
import { store } from "../../shared/model/index.js";
import { updateGeo, updateGeoFull } from "../../features/lists-update/index.js";

const SOURCE = { srs: ".srs", dat: ".dat", none: "нет" };

// One line per category: tag, source, date, error.
function fileLine(tag, f) {
  const name = tag.replace("-", ":");
  let text = `${name} — ${SOURCE[f.source] || f.source}`;
  if (f.source === "none" && f.not_found) text += ": нет в базах, нужны полные базы (.dat)";
  if (f.updated_at) text += `, ${fmtAgo(f.updated_at)}`;
  if (f.error) text += ` · ошибка: ${f.error}`;
  return text;
}

export function renderGeo() {
  const g = store.S.data.geo;
  const el = $("#geo-status");
  const list = $("#geo-files");
  if (!el) return;
  const tags = Object.keys(g.files || {});
  if (g.updated_at) {
    el.textContent = `Обновлено ${fmtAgo(g.updated_at)}: используемых категорий ${tags.length}` +
      (g.sites.length ? `; полные базы (.dat): категорий ${g.sites.length}, кодов IP ${g.ips.length}` : "");
  } else {
    el.textContent = "Не скачаны. Без них работают встроенные списки; режим «Только заблокированные» требует баз.";
  }
  if (g.last_error) el.textContent += ` · ошибка: ${g.last_error}`;
  for (const w of (store.S.status && store.S.status.geo_warnings) || []) el.textContent += ` · ${w}`;
  if (list) {
    list.replaceChildren(...tags.map((t) => {
      const li = document.createElement("li");
      li.textContent = fileLine(t, g.files[t]);
      return li;
    }));
  }
}

export function initGeo() {
  $("#geo-update").addEventListener("click", (e) => updateGeo(e.target));
  $("#geo-full").addEventListener("click", (e) => updateGeoFull(e.target));
}
