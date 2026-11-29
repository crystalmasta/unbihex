// "Цепочки": a form (first, middle, last server) and the list of chains.
// Redrawn only while open and when the data it shows changed.
import { $, esc, onDataClick } from "../../shared/lib/index.js";
import { pingChain, pingChainCandidates } from "../../shared/api/index.js";
import { store } from "../../shared/model/index.js";
import { toast } from "../../shared/ui/index.js";
import { toggleConnect } from "../../features/connect/index.js";
import { selectServer } from "../../features/select-server/index.js";
import { chainList, chainOptions, checkChain, makeChain, optionLabel, pingView, removeChain, stepHops } from "../../features/server-via/index.js";
import { chainsMarkup } from "./markup.js";

let optSig = null;
let listSig = null;
let chains = [];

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

function fillSelect(i, list, head) {
  const el = $(SEL[i]);
  const old = el.value;
  el.innerHTML = (head ? `<option value="">${head}</option>` : '<option value="">— выберите сервер —</option>') +
    list.map((s) => `<option value="${s.id}" data-name="${esc(s.name)}">${esc(s.name)}</option>`).join("");
  el.value = list.some((s) => s.id === old) ? old : "";
  labelOptions(i);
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
  const opts = chainOptions([...servers]);
  const oSig = opts.map((s) => s.id + s.name).join("|");
  if (oSig !== optSig) {
    optSig = oSig;
    fillSelect(0, opts);
    fillSelect(1, opts, "— без промежуточного —");
    fillSelect(2, opts);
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
    labelOptions(k);
    setCandBtn(k, false);
  }
  for (let k = i; k < 3; k++) measureStep(k);
}

function setCandBtn(i, busy) {
  const b = $(`#chain-cand-${i}`);
  b.disabled = busy;
  b.textContent = busy ? "…" : "Пинг вариантов";
}

async function measureCandidates(i) {
  const prefix = stepHops(i, sel());
  if (!prefix) return toast("Сначала выберите предыдущий сервер", "error");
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
    labelOptions(i);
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
