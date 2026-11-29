// Chains as a whole: remove one, change the allowed length.
import { reported, setServerVia } from "../../shared/api/index.js";
import { refresh, store } from "../../shared/model/index.js";
import { toast } from "../../shared/ui/index.js";
import { applySettings } from "../../entities/settings/index.js";

// The server connects directly again; the servers stay.
export async function removeChain(id) {
  try {
    await reported(setServerVia(id, null));
    toast("Цепочка удалена", "ok");
  } catch {
    // reported() already showed the error
  }
  await refresh();
}

// `max_chain`: 1 (chains off), 2 or 3 servers; saved like the Save button of the settings.
export async function setMaxChain(n) {
  const cur = store.S.data.settings;
  if (cur.max_chain === n) return;
  await applySettings({ ...cur, max_chain: n }, "Длина цепочки сохранена");
}
