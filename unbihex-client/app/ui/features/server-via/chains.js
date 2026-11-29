// Pure chain logic (no store, no DOM): the chain list of a state snapshot, the select
// options, the check of a choice and the order of `set_server_via` calls on creation.

const byName = (a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }) || (a.id < b.id ? -1 : 1);

// Servers a chain may be made of, sorted by name.
export const chainOptions = (servers) => servers.filter((s) => !s.unsupported).sort(byName);

// Chains of a snapshot: the last server has a `via` and nobody goes through it.
// `{ id, names: [first..last], error }`, sorted by the name of the last server.
export function chainList(servers) {
  const byId = new Map(servers.map((s) => [s.id, s]));
  const used = new Set(servers.filter((s) => s.via).map((s) => s.via));
  return servers
    .filter((s) => s.via && !used.has(s.id))
    .sort(byName)
    .map((last) => {
      const hops = [];
      let error = "";
      for (let c = last, n = 0; c && n < 8; c = c.via && byId.get(c.via), n++) {
        hops.unshift(c);
        if (c.via && !byId.has(c.via)) {
          hops.unshift({ name: "удалён" });
          error = error || "первый сервер удалён";
        }
        if (c.unsupported) error = error || c.unsupported;
      }
      if (!error && hops.some((h) => h.chain_error)) error = "цепочка недоступна";
      return { id: last.id, hops: hops.map((h) => h.name), mid: hops.length === 3 ? hops[1].id : null, first: hops[0].id, error };
    });
}

// Ids in order first, [mid], last -> an error text or null. A first server that already
// goes through another one is refused: the chain would silently get longer.
export function checkChain({ first, mid, last }, servers = []) {
  if (!first || !last) return "Выберите первый и последний сервер";
  const ids = [first, mid, last].filter(Boolean);
  if (new Set(ids).size !== ids.length) return "Один и тот же сервер нельзя выбрать дважды";
  const get = (id) => servers.find((s) => s.id === id);
  if (get(first)?.via) return "Первый сервер уже идёт через другой сервер";
  // Nothing is rebuilt on its own: a server of another chain is refused, not moved.
  const used = (id) => servers.some((s) => s.via === id);
  if (mid && (get(mid)?.via || used(mid))) return "Промежуточный сервер уже входит в другую цепочку";
  if (get(last)?.via || used(last)) return "Последний сервер уже входит в другую цепочку";
  return null;
}

// Creates the chain: raises `max_chain` if needed, then `via` of mid and last; an error
// at the second step undoes the first. `api`: { servers(), maxChain(), setMaxChain(n), setVia(id, via) }.
export async function createChain(api, sel) {
  const bad = checkChain(sel, api.servers());
  if (bad) throw new Error(bad);
  const need = sel.mid ? 3 : 2;
  if (api.maxChain() < need) await api.setMaxChain(need);
  if (sel.mid) {
    await api.setVia(sel.mid, sel.first);
    try {
      await api.setVia(sel.last, sel.mid);
    } catch (e) {
      await api.setVia(sel.mid, null).catch(() => {});
      throw e;
    }
  } else {
    await api.setVia(sel.last, sel.first);
  }
}

// Servers whose delay the step `step` (0 first, 1 middle, 2 last) shows: the chosen
// ones in front plus the step's own server `own` (or, for a candidate, the candidate).
// `null`: a step in front is not chosen yet.
export function stepHops(step, sel, own) {
  const front = [sel.first, sel.mid].slice(0, step);
  if (step === 2 && !sel.mid) front.pop(); // the middle server is optional
  if (front.some((id) => !id)) return null;
  return own === undefined ? front : [...front, own];
}

// A delay result as a short text and a colour class, like `pingHtml`.
export function pingView(r) {
  if (!r) return { text: "", cls: "" };
  if (r.ms != null) return { text: `${r.ms} мс`, cls: r.ms < 300 ? "good" : r.ms < 800 ? "mid" : "bad" };
  const e = r.error || "ошибка";
  return { text: e.length > 40 ? `${e.slice(0, 38)}…` : e, cls: "bad", title: e };
}

// The text of a select option once its delay is known.
export const optionLabel = (name, r) => {
  if (!r) return name;
  return `${name} — ${r.ms != null ? `${r.ms} мс` : "ошибка"}`;
};
