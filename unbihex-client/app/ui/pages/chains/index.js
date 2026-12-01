// "Цепочки": a form (first, middle, last server) and the list of chains.
// Redrawn only while open and when the data it shows changed.
import { $, esc, onDataClick } from "../../shared/lib/index.js";
import { pingChain, pingChainCandidates } from "../../shared/api/index.js";
import { store } from "../../shared/model/index.js";
import { toast } from "../../shared/ui/index.js";
import { toggleConnect } from "../../features/connect/index.js";
import { selectServer } from "../../features/select-server/index.js";
import { templates } from "../../entities/template/index.js";
import { chainList, checkChain, makeChain, optionLabel, pingView, planAuto, poolIds, removeChain, stepHops, stepOptions } from "../../features/server-via/index.js";
import { chainsMarkup } from "./markup.js";

let optSig = null;
let listSig = null;
let chains = [];
let searchTimer = 0;

const KEYS = ["first", "mid", "last"];
const SEL = ["#chain-first", "#chain-mid", "#chain-last"];
// Per step: the counter that drops stale answers, the delay candidates got through the
// chosen servers in front ({id: result}, null: not measured) and the running flags.
const seqPing = [0, 0, 0];
const seqCand = [0, 0, 0];
const cands = [null, null, null];

export function mountChains() {
  $("#view-chains").innerHTML = chainsMarkup;
}

const sel = () => ({ first: $("#chain-first").value, mid: $("#chain-mid").value, last: $("#chain-last").value });

// Options stay in name order; a measured delay only changes the option text.
function labelOptions(i) {
  const res = cands[i];
  for (const o of $(SEL[i]).options) if (o.value) o.textContent = optionLabel(o.dataset.name, res && res[o.value]);
}

// Options of step `i` for the pool, the search and the order; the chosen server (or `want`)
// stays selected even when the filter hides it.
function fillSelect(i, want) {
  const el = $(SEL[i]);
  const keep = want === undefined ? el.value : want;
  const list = stepOptions(store.S.data.servers, {
    pool: poolIds(templates(), $("#chain-pool").value),
    query: $("#chain-search").value,
    sortPing: $("#chain-sort").checked,
    res: cands[i],
    keep,
  });
  const head = i === 1 ? "— без промежуточного —" : "— выберите сервер —";
  el.innerHTML = `<option value="">${head}</option>` +
    list.map((s) => `<option value="${s.id}" data-name="${esc(s.name)}">${esc(s.name)}</option>`).join("");
  el.value = list.some((s) => s.id === keep) ? keep : "";
  labelOptions(i);
}

const fillAll = (want = {}) => KEYS.forEach((k, i) => fillSelect(i, want[k]));

// The pool select: "all servers" and the auto-select templates; the choice is kept.
function fillPool() {
  const el = $("#chain-pool");
  const old = el.value;
  el.innerHTML = '<option value="">Все серверы</option>' +
    templates().map((t) => `<option value="${t.id}">${esc(t.name)}</option>`).join("");
  el.value = templates().some((t) => t.id === old) ? old : "";
}

function drawPreview() {
  const name = (el) => (el.value ? el.selectedOptions[0].dataset.name : "…");
  const parts = [name($("#chain-first")), ...($("#chain-mid").value ? [name($("#chain-mid"))] : []), name($("#chain-last"))];
  $("#chain-preview").textContent = ["Вы", ...parts, "Интернет"].join(" → ");
}

function listHtml() {
  if (!chains.length) return '<div class="chain-row empty-row">Цепочек пока нет</div>';
  const cur = store.S.status.connected && store.S.status.info ? store.S.status.info.server_id : null;
  return chains.map((c) => {
    const on = c.id === cur;
    return `<div class="chain-row${c.error ? " broken" : ""}">
      <div class="chain-text">${c.hops.map(esc).join(" → ")}${c.error ? `<div class="reason">${esc(c.error)}</div>` : ""}</div>
      <button class="btn small primary" data-chain-connect="${c.id}"${on || c.error ? " disabled" : ""}>${on ? "Подключено" : "Подключиться"}</button>
      <button class="btn small danger" data-chain-del="${c.id}">Удалить</button>
    </div>`;
  }).join("");
}

export function renderChains() {
  // Not while another screen is open: it is drawn when the screen is opened.
  if (!$("#view-chains").classList.contains("active")) return;
  const servers = store.S.data.servers;
  const oSig = servers.map((s) => s.id + s.name + (s.unsupported ? "!" : "")).join("|") + "#" +
    templates().map((t) => `${t.id}${t.name}${t.servers.join()}`).join("|");
  if (oSig !== optSig) {
    optSig = oSig;
    fillPool();
    fillAll();
    drawPreview();
  }
  const cur = store.S.status.connected && store.S.status.info ? store.S.status.info.server_id : "";
  const lSig = servers.map((s) => [s.id, s.name, s.via, s.chain_error, s.unsupported].join(",")).join("|") + "#" + cur;
  if (lSig !== listSig) {
    listSig = lSig;
    chains = chainList([...servers]);
    $("#chain-list").innerHTML = listHtml();
  }
}

function setPing(i, r, text) {
  const el = $(`#chain-ping-${i}`);
  const v = text ? { text, cls: "" } : pingView(r);
  el.className = `ping-val ping ${v.cls}`;
  el.textContent = v.text;
  el.title = v.title || "Измерить ещё раз";
}

// The delay of step `i` through the servers chosen in front of it.
async function measureStep(i) {
  const n = ++seqPing[i];
  const s = sel();
  if (!s[KEYS[i]]) return setPing(i, null);
  const hops = stepHops(i, s, s[KEYS[i]]);
  if (!hops) return setPing(i, null, "выберите предыдущий сервер");
  setPing(i, null, "…");
  let r;
  try {
    r = await pingChain(hops);
  } catch (e) {
    r = { error: String(e) };
  }
  if (n === seqPing[i]) setPing(i, r);
}

// A step changed: the later steps are measured through another prefix.
function stepChanged(i) {
  for (let k = i + 1; k < 3; k++) {
    seqCand[k]++;
    cands[k] = null;
    if ($("#chain-sort").checked) fillSelect(k);
    else labelOptions(k);
    setCandBtn(k, false);
  }
  for (let k = i; k < 3; k++) measureStep(k);
}

function setCandBtn(i, busy) {
  const b = $(`#chain-cand-${i}`);
  b.disabled = busy;
  b.textContent = busy ? "…" : "Пинг вариантов";
}

async function measureCandidates(i, quiet = false) {
  const prefix = stepHops(i, sel());
  if (!prefix) return quiet ? undefined : toast("Сначала выберите предыдущий сервер", "error");
  const n = ++seqCand[i];
  const ids = [...$(SEL[i]).options].map((o) => o.value).filter(Boolean);
  setCandBtn(i, true);
  let res = null;
  try {
    res = Object.fromEntries(await pingChainCandidates(prefix, ids));
  } catch (e) {
    toast(String(e), "error");
  }
  if (n !== seqCand[i]) return;
  setCandBtn(i, false);
  if (res) {
    cands[i] = res;
    // Sorted by delay: the options are drawn again, the choice stays.
    if ($("#chain-sort").checked) fillSelect(i);
    else labelOptions(i);
  }
}

// Delays of the variants of every step at once; a step whose previous one is not chosen is skipped.
async function pingAll() {
  const skipped = KEYS.map((_, i) => i).filter((i) => i > 0 && !stepHops(i, sel()));
  if (skipped.length) toast(`Шаг ${skipped.map((i) => i + 1).join(", ")} пропущен: сначала выберите предыдущий сервер`, "error");
  await Promise.all([0, 1, 2].filter((i) => !skipped.includes(i)).map((i) => measureCandidates(i, true)));
}

// Auto pick: only fills the form; the chain is made by "Create".
let autoRun = 0;
function autoUi(busy, text = "") {
  $("#chain-auto").disabled = busy;
  $("#chain-auto-cancel").hidden = !busy;
  $("#chain-auto-status").textContent = text;
}

async function autoPick() {
  const length = store.S.data.settings.max_chain || 2;
  if (length < 2) return toast("Цепочки выключены: в настройках разрешите длину 2 или 3", "error");
  const n = ++autoRun;
  autoUi(true, "Подготовка…");
  try {
    const r = await planAuto({
      servers: store.S.data.servers,
      pool: poolIds(templates(), $("#chain-pool").value),
      length: Math.min(length, 3),
      ping: pingChainCandidates,
      rng: Math.random,
      stale: () => n !== autoRun,
      onStep: (k, of, count) => autoUi(true, `Шаг ${k} из ${of}: проверяю ${count} серверов…`),
    });
    if (!r) return;
    for (let k = 0; k < 3; k++) {
      seqCand[k]++;
      cands[k] = null;
      setCandBtn(k, false);
    }
    fillAll(r);
    drawPreview();
    stepChanged(0);
    autoUi(false, "Подобрано: проверьте и нажмите «Создать»");
  } catch (e) {
    if (n === autoRun) {
      autoUi(false, "");
      toast(e instanceof Error ? e.message : String(e), "error");
    }
  }
}

async function connectChain(id) {
  const st = store.S.status;
  if (st.connected && st.info && st.info.server_id === id) return;
  await selectServer(id);
  if (!store.S.status.connected) await toggleConnect();
}

export function initChains() {
  SEL.forEach((id, i) => {
    $(id).addEventListener("change", () => {
      drawPreview();
      stepChanged(i);
    });
    $(`#chain-ping-${i}`).addEventListener("click", () => measureStep(i));
    $(`#chain-cand-${i}`).addEventListener("click", () => measureCandidates(i));
  });
  // Pool, search and order only redraw the lists; the chosen servers stay.
  $("#chain-pool").addEventListener("change", () => fillAll());
  $("#chain-sort").addEventListener("change", () => fillAll());
  $("#chain-search").addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => fillAll(), 150);
  });
  $("#chain-ping-all").addEventListener("click", pingAll);
  $("#chain-auto").addEventListener("click", autoPick);
  $("#chain-auto-cancel").addEventListener("click", () => {
    autoRun++;
    autoUi(false, "Подбор отменён");
  });
  $("#chain-create").addEventListener("click", async () => {
    const s = sel();
    const bad = checkChain(s, store.S.data.servers);
    if (bad) return toast(bad, "error");
    const btn = $("#chain-create");
    btn.disabled = true;
    try {
      await makeChain(s);
    } finally {
      btn.disabled = false;
      drawPreview();
    }
  });
  SEL.forEach((_, i) => setPing(i, null));
  onDataClick("data-chain-connect", (t) => connectChain(t.dataset.chainConnect));
  onDataClick("data-chain-del", (t) => {
    const c = chains.find((x) => x.id === t.dataset.chainDel);
    if (c) removeChain([c.id, c.mid]);
  });
}
