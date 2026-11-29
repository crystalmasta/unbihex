// Chain of one server (the "⋯" menu): which server it connects through.
import { reported, setServerVia } from "../../shared/api/index.js";
import { $, esc } from "../../shared/lib/index.js";
import { refresh } from "../../shared/model/index.js";
import { mountDialog } from "../../shared/ui/index.js";
import { findServer } from "../../entities/server/index.js";
import { viaCandidates } from "./candidates.js";
import { mountChainDialog } from "./chain-dialog.js";
import { viaDialogMarkup } from "./markup.js";

export { viaCandidates };
export { openChainDialog } from "./chain-dialog.js";
export { removeChain, setMaxChain } from "./chain-actions.js";

let viaServer = null;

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
  mountChainDialog();
  $("#via-save").addEventListener("click", saveVia);
}
