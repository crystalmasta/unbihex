// "Цепочки": the explanation, the chain length switch and the chain cards.
import { $, $$ } from "../../shared/lib/index.js";
import { store } from "../../shared/model/index.js";
import { openChainDialog, setMaxChain } from "../../features/server-via/index.js";
import { initChainList, renderChainList } from "../../widgets/chain-list/index.js";
import { chainsMarkup } from "./markup.js";

export function mountChains() {
  $("#view-chains").innerHTML = chainsMarkup;
}

export function renderChains() {
  const max = store.S.data.settings.max_chain || 2;
  const off = max === 1;
  $$("#chain-len button").forEach((b) => b.classList.toggle("active", Number(b.dataset.chainMax) === max));
  $("#chain-off-hint").hidden = !off;
  $("#chain-create").disabled = off;
  $("#chain-list").classList.toggle("inactive", off);
  renderChainList();
}

export function initChains() {
  initChainList();
  $("#chain-create").addEventListener("click", () => openChainDialog());
  $("#chain-len").addEventListener("click", (e) => {
    const b = e.target.closest("[data-chain-max]");
    if (b) setMaxChain(Number(b.dataset.chainMax));
  });
}
