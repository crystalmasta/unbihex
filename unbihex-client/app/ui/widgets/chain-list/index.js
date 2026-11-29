// "Цепочки": a card per server that goes through other servers, and the card's menu.
import { $, esc, onDataClick } from "../../shared/lib/index.js";
import { store } from "../../shared/model/index.js";
import { mountDialog } from "../../shared/ui/index.js";
import { chainHops, findServer, pingHtml } from "../../entities/server/index.js";
import { toggleConnect } from "../../features/connect/index.js";
import { pingOne } from "../../features/ping/index.js";
import { selectServer } from "../../features/select-server/index.js";
import { openChainDialog, removeChain } from "../../features/server-via/index.js";
import { chainMenuMarkup } from "./markup.js";

let menuServer = null;

function pathHtml(id) {
  const hops = chainHops(id);
  const chips = hops.map((h, i) => {
    const cls = i === hops.length - 1 ? " exit" : "";
    return h ? `<span class="hop${cls}" title="${esc(h.name)}">${esc(h.name)}</span>` : '<span class="hop bad-hop">удалён</span>';
  });
  return ['<span class="hop you">Вы</span>', ...chips].join('<span class="arrow">→</span>');
}

function cardHtml(s) {
  const S = store.S;
  const on = S.status.connected && S.status.info && S.status.info.server_id === s.id;
  const sel = s.id === S.data.selected;
  const err = s.chain_error || s.unsupported;
  const foot = err
    ? `<span class="reason">${esc(s.unsupported || "цепочка недоступна")}</span>`
    : `<button class="ping-btn" data-chain-ping="${s.id}" title="Измерить пинг через цепочку">${pingHtml(s)}</button>`;
  return `<div class="chain-card${err ? " broken" : ""}${sel ? " selected" : ""}" data-chain="${s.id}">
    <div class="chain-path">${pathHtml(s.id)}</div>
    <div class="chain-foot">
      ${foot}
      <span class="spacer"></span>
      <button class="btn small primary" data-chain-connect="${s.id}"${on || err ? " disabled" : ""}>${on ? "Подключено" : "Подключиться"}</button>
      <button class="icon-btn more-btn" data-chain-menu="${s.id}" aria-label="Действия с цепочкой" title="Действия"><svg viewBox="0 0 24 24"><circle cx="5" cy="12" r="1.3"/><circle cx="12" cy="12" r="1.3"/><circle cx="19" cy="12" r="1.3"/></svg></button>
    </div>
  </div>`;
}

export function renderChainList() {
  const chains = store.S.data.servers.filter((s) => s.via);
  const off = (store.S.data.settings.max_chain || 2) === 1;
  $("#chain-list").innerHTML = chains.length
    ? chains.map(cardHtml).join("")
    : `<div class="empty">Цепочек пока нет<br/>Цепочка прячет ваш адрес от сайтов и первого сервера: пригодится, если один сервер заблокирован или вам не нужно, чтобы он знал ваш адрес.<br/><button class="btn primary" data-chain-new="1"${off ? " disabled" : ""}>Создать цепочку</button></div>`;
}

async function connectChain(id) {
  const S = store.S;
  if (S.status.connected && S.status.info && S.status.info.server_id === id) return;
  await selectServer(id);
  if (!store.S.status.connected) await toggleConnect();
}

// Action of the card menu on the server it was opened for.
function menuAction(fn) {
  const id = menuServer;
  $("#dlg-chain-menu").close();
  if (id) fn(id);
}

export function mountChainList() {
  mountDialog(chainMenuMarkup);
  $("#chain-edit").addEventListener("click", () => menuAction(openChainDialog));
  $("#chain-del").addEventListener("click", () => menuAction(removeChain));
  $("#chain-menu-close").addEventListener("click", () => $("#dlg-chain-menu").close());
}

export function initChainList() {
  onDataClick("data-chain-connect", (t) => connectChain(t.dataset.chainConnect));
  onDataClick("data-chain-ping", (t) => pingOne(t.dataset.chainPing));
  onDataClick("data-chain-new", () => openChainDialog());
  onDataClick("data-chain-menu", (t) => {
    const s = findServer(t.dataset.chainMenu);
    if (!s) return;
    menuServer = s.id;
    $("#chain-menu-name").textContent = s.name;
    $("#chain-menu-path").innerHTML = pathHtml(s.id);
    $("#dlg-chain-menu").showModal();
  });
}
