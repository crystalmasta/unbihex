// Chain of one server (the "⋯" menu): which server it connects through.
import { reported, setServerVia } from "../../shared/api/index.js";
import { $, esc } from "../../shared/lib/index.js";
import { refresh, store } from "../../shared/model/index.js";
import { mountDialog } from "../../shared/ui/index.js";
import { findServer } from "../../entities/server/index.js";
import { viaDialogMarkup } from "./markup.js";

let viaServer = null;

// Servers in the chain that ends at `s` (itself included), following `via`.
function chainLen(byId, s) {
  let n = 0;
  for (let c = s; c && n <= 8; c = c.via && byId.get(c.via)) n++;
  return n;
}

// Servers that may become the first hop of `id`. The backend checks again.
export function viaCandidates(id) {
  const S = store.S.data;
  const all = S.servers;
  const byId = new Map(all.map((x) => [x.id, x]));
  const me = byId.get(id);
  if (!me) return [];
  const max = S.settings.max_chain || 2;
  // Servers that go through `me` make the chain longer: take the deepest one.
  const below = Math.max(0, ...all.filter((x) => x.id !== id).map((x) => {
    let n = 0;
    for (let c = x; c && n <= 8; c = c.via && byId.get(c.via)) {
      if (c.id === id) return n;
      n++;
    }
    return 0;
  }));
  return all.filter((c) => {
    if (c.id === id || c.unsupported) return false;
    // A cycle: the chain of `c` already leads through `me`.
    for (let x = c, n = 0; x && n <= 8; x = x.via && byId.get(x.via), n++) if (x.id === id) return false;
    return chainLen(byId, c) + 1 + below <= max;
  });
}

export function openViaDialog(id) {
  const s = findServer(id);
  if (!s) return;
  viaServer = id;
  $("#via-server").textContent = s.name;
  const cands = viaCandidates(id);
  $("#via-select").innerHTML =
    '<option value="">Напрямую (без цепочки)</option>' +
    cands.map((c) => `<option value="${c.id}">${esc(c.name)}</option>`).join("");
  $("#via-select").value = cands.some((c) => c.id === s.via) ? s.via : "";
  $("#dlg-via").showModal();
}

async function saveVia() {
  const via = $("#via-select").value || null;
  $("#dlg-via").close();
  await reported(setServerVia(viaServer, via)).catch(() => {});
  await refresh();
}

export function mountServerVia() {
  mountDialog(viaDialogMarkup);
  $("#via-save").addEventListener("click", saveVia);
}
