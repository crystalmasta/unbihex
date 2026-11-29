// Which servers may become the first hop of another one. The backend checks again.
import { store } from "../../shared/model/index.js";

// Servers in the chain that ends at `s` (itself included), following `via`.
function chainLen(byId, s) {
  let n = 0;
  for (let c = s; c && n <= 8; c = c.via && byId.get(c.via)) n++;
  return n;
}

// Servers of `all` that may become the first hop of `id` when chains hold up to `max` servers.
export function candidatesIn(all, id, max) {
  const byId = new Map(all.map((x) => [x.id, x]));
  if (!byId.has(id)) return [];
  // Servers that go through `id` make the chain longer: take the deepest one.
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
    // A cycle: the chain of `c` already leads through `id`.
    for (let x = c, n = 0; x && n <= 8; x = x.via && byId.get(x.via), n++) if (x.id === id) return false;
    return chainLen(byId, c) + 1 + below <= max;
  });
}

export const viaCandidates = (id) => {
  const S = store.S.data;
  return candidatesIn(S.servers, id, S.settings.max_chain || 2);
};
