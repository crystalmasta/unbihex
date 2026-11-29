// "Цепочки": a form (first, middle, last server) and the list of chains.
// Redrawn only while open and when the data it shows changed.
import { $, esc, onDataClick } from "../../shared/lib/index.js";
import { store } from "../../shared/model/index.js";
import { toast } from "../../shared/ui/index.js";
import { toggleConnect } from "../../features/connect/index.js";
import { selectServer } from "../../features/select-server/index.js";
import { chainList, chainOptions, checkChain, makeChain, removeChain } from "../../features/server-via/index.js";
import { chainsMarkup } from "./markup.js";

let optSig = null;
let listSig = null;
let chains = [];

export function mountChains() {
  $("#view-chains").innerHTML = chainsMarkup;
}

const sel = () => ({ first: $("#chain-first").value, mid: $("#chain-mid").value, last: $("#chain-last").value });

function fillSelect(el, list, head) {
  const old = el.value;
  el.innerHTML = (head ? `<option value="">${head}</option>` : '<option value="">— выберите сервер —</option>') +
    list.map((s) => `<option value="${s.id}">${esc(s.name)}</option>`).join("");
  el.value = list.some((s) => s.id === old) ? old : "";
}

function drawPreview() {
  const name = (el) => (el.value ? el.selectedOptions[0].textContent : "…");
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
    fillSelect($("#chain-first"), opts);
    fillSelect($("#chain-mid"), opts, "— без промежуточного —");
    fillSelect($("#chain-last"), opts);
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

async function connectChain(id) {
  const st = store.S.status;
  if (st.connected && st.info && st.info.server_id === id) return;
  await selectServer(id);
  if (!store.S.status.connected) await toggleConnect();
}

export function initChains() {
  for (const id of ["#chain-first", "#chain-mid", "#chain-last"]) $(id).addEventListener("change", drawPreview);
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
  onDataClick("data-chain-connect", (t) => connectChain(t.dataset.chainConnect));
  onDataClick("data-chain-del", (t) => {
    const c = chains.find((x) => x.id === t.dataset.chainDel);
    if (c) removeChain([c.id, c.mid]);
  });
}
