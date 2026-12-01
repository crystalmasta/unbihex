import assert from "node:assert/strict";
import test from "node:test";
import { NOT_ENOUGH, autoCandidates, planAuto, poolIds, stepOptions, topPick } from "../../app/ui/features/server-via/chain-auto.js";

const S = (id, name, o = {}) => ({ id, name, via: null, ...o });
const servers = [S("a", "Alpha"), S("b", "Bravo"), S("c", "Charlie"), S("d", "Delta"), S("e", "Echo"), S("u", "Unsup", { unsupported: "x" })];
const names = (l) => l.map((s) => s.name);

test("pool by template and by search", () => {
  const tpls = [{ id: "t", servers: ["b", "c", "u"] }];
  assert.equal(poolIds(tpls, ""), null);
  const pool = poolIds(tpls, "t");
  assert.deepEqual(names(stepOptions(servers, { pool })), ["Bravo", "Charlie"]);
  assert.deepEqual(names(stepOptions(servers, { query: " ECH " })), ["Echo"]);
  assert.deepEqual(names(stepOptions(servers, { pool, query: "a" })), ["Charlie", "Bravo"].sort());
});

test("chosen server stays when the filter hides it", () => {
  assert.deepEqual(names(stepOptions(servers, { query: "zzz", keep: "d" })), ["Delta"]);
  assert.deepEqual(names(stepOptions(servers, { query: "zzz", keep: "u" })), []);
});

test("sort by ping: working, failed, unmeasured last by name", () => {
  const res = { d: { ms: 50 }, b: { ms: 20 }, e: { error: "x" } };
  assert.deepEqual(names(stepOptions(servers, { sortPing: true, res })), ["Bravo", "Delta", "Echo", "Alpha", "Charlie"]);
  assert.deepEqual(names(stepOptions(servers, { sortPing: true, res: null })), ["Alpha", "Bravo", "Charlie", "Delta", "Echo"]);
  assert.deepEqual(names(stepOptions(servers, { res })), ["Alpha", "Bravo", "Charlie", "Delta", "Echo"]);
});

test("topPick: top 5 of working, deterministic rng", () => {
  const r = [["a", { ms: 10 }], ["b", { ms: 20 }], ["c", { error: "x" }], ["d", { ms: 30 }], ["e", { ms: 40 }], ["f", { ms: 50 }], ["g", { ms: 60 }], ["h", { ms: 5 }]];
  assert.equal(topPick(r, () => 0), "h");
  assert.equal(topPick(r, () => 0.999), "e"); // 5th fastest; "f" (6th) never wins
  assert.equal(topPick(r, () => 0.5), "b"); // floor(0.5 * 5) = 2 -> h a b
  assert.equal(topPick([["c", { error: "x" }]], () => 0), null);
  assert.equal(topPick([], () => 0), null);
});

test("auto candidates skip unsupported, chained and used servers", () => {
  const sv = [S("a", "A"), S("b", "B", { via: "a" }), S("c", "C"), S("u", "U", { unsupported: "x" }), S("d", "D")];
  assert.deepEqual(autoCandidates(sv), ["c", "d"]); // a is used by b, b has via
  assert.deepEqual(autoCandidates(sv, new Set(["d", "a"])), ["d"]);
});

// ping stub: delay = table[id] (+ calls log); ids missing in the table fail.
function stub(table, calls = []) {
  return async (prefix, cand) => {
    calls.push([[...prefix], [...cand]]);
    return cand.map((id) => [id, id in table ? { ms: table[id] } : { error: "down" }]);
  };
}
const pool5 = [S("a", "A"), S("b", "B"), S("c", "C"), S("d", "D"), S("e", "E"), S("f", "F"), S("g", "G")];

test("planAuto builds 3 steps through the picked prefix without repeats", async () => {
  const calls = [];
  const steps = [];
  const table = { a: 10, b: 20, c: 30, d: 40, e: 50, f: 60, g: 70 };
  const r = await planAuto({ servers: pool5, length: 3, ping: stub(table, calls), rng: () => 0, onStep: (k, of, n) => steps.push([k, of, n]) });
  assert.deepEqual(r, { first: "a", mid: "b", last: "c" });
  assert.deepEqual(calls.map((c) => c[0]), [[], ["a"], ["a", "b"]]);
  assert.deepEqual(calls[1][1], ["b", "c", "d", "e", "f", "g"]);
  assert.deepEqual(steps, [[1, 3, 7], [2, 3, 6], [3, 3, 5]]);
  // The slowest of the top 5 with rng ~1: g (70) is out of the top 5 of step 1.
  const r2 = await planAuto({ servers: pool5, length: 2, ping: stub(table), rng: () => 0.99 });
  assert.equal(r2.first, "e"); // 5th fastest of 7 with rng 0.99
  assert.notEqual(r2.last, r2.first);
});

test("planAuto respects the pool, busy servers and failures", async () => {
  const sv = [S("a", "A"), S("b", "B", { via: "a" }), S("c", "C"), S("d", "D"), S("u", "U", { unsupported: "x" })];
  const calls = [];
  const r = await planAuto({ servers: sv, pool: new Set(["a", "b", "c", "d", "u"]), length: 2, ping: stub({ c: 5, d: 9, u: 1, b: 1 }, calls), rng: () => 0 });
  assert.deepEqual(calls[0][1], ["c", "d"]);
  assert.deepEqual(r, { first: "c", mid: "", last: "d" });
});

test("planAuto: not enough working servers", async () => {
  const bad = (p) => assert.rejects(p, { message: NOT_ENOUGH });
  await bad(planAuto({ servers: pool5.slice(0, 1), length: 2, ping: stub({ a: 1 }), rng: () => 0 }));
  await bad(planAuto({ servers: pool5, length: 3, ping: stub({}), rng: () => 0 }));
  // Only one works in step 2: nothing left for the third.
  const ping = async (prefix, cand) => cand.map((id) => [id, prefix.length === 0 || id === "z" ? { ms: 1 } : { error: "x" }]);
  await bad(planAuto({ servers: pool5, length: 2, ping, rng: () => 0 }));
});

test("planAuto: a cancelled run returns null", async () => {
  let stale = false;
  const r = await planAuto({ servers: pool5, length: 2, ping: async (p, c) => { stale = true; return c.map((id) => [id, { ms: 1 }]); }, rng: () => 0, stale: () => stale });
  assert.equal(r, null);
});

test("redraw keeps the chosen value for an unchanged and a changed list", () => {
  const keep = "c";
  for (const query of ["", "alpha", "zzz"]) assert.ok(stepOptions(servers, { query, keep }).some((s) => s.id === "c"));
});
