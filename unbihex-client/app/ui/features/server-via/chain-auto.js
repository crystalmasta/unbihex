// Pure logic of the "Chains" form: the pool (all servers or an auto-select template), the
// name search, the order by measured delay and the automatic pick of a chain. No store, no DOM.
import { chainOptions } from "./chains.js";

export const NOT_ENOUGH = "Не хватает рабочих серверов в пуле";
// A step picks a random server among this many of the fastest working ones.
export const TOP = 5;

const byMs = (res) => (a, b) => {
  const rank = (s) => (res && res[s.id] ? (res[s.id].ms != null ? 0 : 1) : 2);
  return rank(a) - rank(b) || (rank(a) === 0 ? res[a.id].ms - res[b.id].ms : 0);
};

// Ids of the pool: `null` is every server, otherwise the servers of the template `tplId`.
export function poolIds(templates, tplId) {
  if (!tplId) return null;
  const t = templates.find((x) => x.id === tplId);
  return new Set(t ? t.servers : []);
}

// Options of one step. Filtered by the pool and the name search; with `sortPing` ordered by the
// last measure `res` ({id: result}): working by delay, then failed, then not measured (by name,
// as the rest). The chosen server `keep` stays in the list even when the filter hides it.
export function stepOptions(servers, { pool = null, query = "", sortPing = false, res = null, keep = "" } = {}) {
  const q = query.trim().toLowerCase();
  const all = chainOptions([...servers]); // by name
  let list = all.filter((s) => (!pool || pool.has(s.id)) && (!q || s.name.toLowerCase().includes(q)));
  if (keep && !list.some((s) => s.id === keep)) {
    const k = all.find((s) => s.id === keep);
    if (k) list = [k, ...list];
  }
  return sortPing ? list.sort(byMs(res)) : list; // Array.sort is stable: the name order stays
}

// Servers an automatic chain may take: supported, not going through another server and
// not used by one (the same limits as a manual chain), inside the pool.
export function autoCandidates(servers, pool = null) {
  const used = new Set(servers.filter((s) => s.via).map((s) => s.via));
  return servers.filter((s) => !s.unsupported && !s.via && !used.has(s.id) && (!pool || pool.has(s.id))).map((s) => s.id);
}

// A random one of the `n` fastest working servers of `results` ([[id, {ms, error}]]) or null.
// `rng` is `() => [0, 1)`.
export function topPick(results, rng, n = TOP) {
  const ok = results.filter(([, r]) => r && r.ms != null).sort((a, b) => a[1].ms - b[1].ms || (a[0] < b[0] ? -1 : 1));
  const top = ok.slice(0, n);
  return top.length ? top[Math.min(top.length - 1, Math.floor(rng() * top.length))][0] : null;
}

// The chain of `length` (2 or 3) servers: each step measures what is left through the servers
// already picked. `ping(prefix, candidates)` -> [[id, result]]; `stale()` true: the run was
// cancelled (null is returned); `onStep(n, of, count)` reports progress. Throws NOT_ENOUGH.
export async function planAuto({ servers, pool = null, length, ping, rng, stale = () => false, onStep = () => {} }) {
  const all = autoCandidates(servers, pool);
  const chosen = [];
  for (let step = 0; step < length; step++) {
    const cand = all.filter((id) => !chosen.includes(id));
    if (cand.length < length - step) throw new Error(NOT_ENOUGH);
    onStep(step + 1, length, cand.length);
    const res = await ping([...chosen], cand);
    if (stale()) return null;
    const id = topPick(res.filter(([i]) => cand.includes(i)), rng);
    if (!id) throw new Error(NOT_ENOUGH);
    chosen.push(id);
  }
  return { first: chosen[0], mid: length === 3 ? chosen[1] : "", last: chosen[length - 1] };
}
