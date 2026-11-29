// The "Создать цепочку" dialog: exit server, first server and, with a chain of three,
// one more server before the first. Writes through `set_server_via`.
import { reported, setServerVia } from "../../shared/api/index.js";
import { $, esc } from "../../shared/lib/index.js";
import { refresh, store } from "../../shared/model/index.js";
import { mountDialog, toast } from "../../shared/ui/index.js";
import { chainHops, findServer } from "../../entities/server/index.js";
import { candidatesIn } from "./candidates.js";
import { chainDialogMarkup } from "./markup.js";

const LIST_CAP = 100;
// exit/first/third: server ids; editing: the exit is fixed (an existing chain).
const pick = { exit: null, first: null, third: null, editing: false };

const maxChain = () => store.S.data.settings.max_chain || 2;
const servers = () => store.S.data.servers;

function rowsHtml(list, kind, chosen) {
  const rows = list.slice(0, LIST_CAP).map((s) =>
    `<button type="button" class="pick${s.id === chosen ? " on" : ""}" data-pick="${kind}" data-id="${s.id}"><span class="pick-name">${esc(s.name)}</span><span class="badge">${esc(s.protocol)}</span></button>`);
  if (list.length > LIST_CAP) rows.push(`<p class="hint">Показано ${LIST_CAP} из ${list.length}: уточните поиск.</p>`);
  return rows.join("") || '<p class="hint">Нет подходящих серверов</p>';
}

// Servers as they would be once the exit goes through the first one.
function withExitVia() {
  return servers().map((s) => (s.id === pick.exit ? { ...s, via: pick.first } : s));
}

function draw() {
  const all = servers();
  const exit = all.find((s) => s.id === pick.exit);
  const first = all.find((s) => s.id === pick.first);
  const q = $("#chain-q").value.trim().toLowerCase();
  const exits = all.filter((s) => !s.unsupported && (!q || s.name.toLowerCase().includes(q) || s.host.toLowerCase().includes(q)));
  $("#chain-exit-list").innerHTML = rowsHtml(exits, "exit", pick.exit);
  $("#chain-exit-pick").hidden = pick.editing;
  $("#chain-exit-fixed").hidden = !pick.editing;
  $("#chain-exit-fixed").textContent = exit ? exit.name : "";

  const firsts = exit ? candidatesIn(all, exit.id, maxChain()) : [];
  $("#chain-s2").hidden = !exit;
  $("#chain-first-list").innerHTML = rowsHtml(firsts, "first", pick.first);

  // A first server that already has its own via keeps it; otherwise one more may be added.
  const thirds = exit && first && !first.via && maxChain() >= 3 ? candidatesIn(withExitVia(), first.id, maxChain()) : [];
  $("#chain-s3").hidden = !(exit && first && maxChain() >= 3);
  $("#chain-third-list").innerHTML = first && first.via
    ? `<p class="hint">Первый сервер уже идёт через «${esc(first.via_name || "?")}».</p>`
    : '<button type="button" class="pick' + (pick.third ? "" : " on") + '" data-pick="third" data-id="">Без третьего сервера</button>' + rowsHtml(thirds, "third", pick.third);

  const names = [];
  if (pick.third) names.push(findServer(pick.third)?.name);
  else if (first && first.via) names.push(...chainHops(first.id, all).slice(0, -1).map((h) => h && h.name));
  if (first) names.push(first.name);
  names.push(exit ? exit.name : null);
  const hopHtml = (n, cls = "") => `<span class="hop${n ? "" : " empty-hop"}${cls}">${n ? esc(n) : "…"}</span>`;
  $("#chain-preview").innerHTML = ['<span class="hop you">Вы</span>']
    .concat(names.map((n, i) => hopHtml(n, i === names.length - 1 ? " exit" : "")), '<span class="hop net">Интернет</span>')
    .join('<span class="arrow">→</span>');

  const noFirst = exit && !firsts.length;
  $("#chain-hint").hidden = !noFirst;
  $("#chain-hint").textContent = noFirst ? "Для этого сервера нет подходящего первого: цепочка вышла бы длиннее допустимой или замкнулась." : "";
  $("#chain-save").disabled = !(exit && first);
}

export function openChainDialog(exitId = null) {
  const exit = exitId && findServer(exitId);
  pick.editing = !!exit;
  pick.exit = exit ? exit.id : null;
  pick.first = exit && exit.via && candidatesIn(servers(), exit.id, maxChain()).some((c) => c.id === exit.via) ? exit.via : null;
  pick.third = null;
  $("#chain-q").value = "";
  $("#chain-title").textContent = exit ? "Изменить цепочку" : "Создать цепочку";
  $("#chain-save").textContent = exit ? "Сохранить" : "Создать";
  draw();
  $("#dlg-chain").showModal();
}

async function save() {
  const { exit, first, third } = pick;
  const prevFirstVia = findServer(first)?.via ?? null;
  $("#dlg-chain").close();
  let firstChanged = false;
  try {
    if (third) {
      await reported(setServerVia(first, third));
      firstChanged = true;
    }
    await reported(setServerVia(exit, first));
    toast(pick.editing ? "Цепочка сохранена" : "Цепочка создана", "ok");
  } catch {
    // The error is in a toast; the chosen servers stay in the dialog. A half-made chain is undone.
    if (firstChanged) await setServerVia(first, prevFirstVia).catch(() => {});
    await refresh();
    draw();
    $("#dlg-chain").showModal();
    return;
  }
  await refresh();
}

export function mountChainDialog() {
  mountDialog(chainDialogMarkup);
  $("#chain-q").addEventListener("input", draw);
  $("#chain-save").addEventListener("click", save);
  $("#dlg-chain").addEventListener("click", (e) => {
    const b = e.target.closest("[data-pick]");
    if (!b) return;
    const kind = b.dataset.pick;
    pick[kind] = b.dataset.id || null;
    // Changing a step invalidates the ones after it.
    if (kind === "exit") pick.first = pick.third = null;
    if (kind === "first") pick.third = null;
    draw();
  });
}
