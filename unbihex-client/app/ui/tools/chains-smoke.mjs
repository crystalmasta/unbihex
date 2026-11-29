#!/usr/bin/env node
// Smoke test of the pure chain logic: node app/ui/tools/chains-smoke.mjs
import assert from "node:assert/strict";
import { chainList, chainOptions, checkChain, createChain } from "../features/server-via/chains.js";

const S = (id, name, o = {}) => ({ id, name, via: null, ...o });
const snap = [S("a", "Alpha"), S("b", "Bravo", { via: "a" }), S("c", "Charlie", { via: "b" }), S("d", "Delta"),
  S("e", "Echo", { via: "d", chain_error: true }), S("f", "Fox", { unsupported: "x" }), S("g", "Golf", { via: "f", unsupported: "y" })];

const list = chainList(snap);
assert.deepEqual(list.map((c) => c.hops), [["Alpha", "Bravo", "Charlie"], ["Delta", "Echo"], ["Fox", "Golf"]]);
assert.equal(list[0].mid, "b");
assert.equal(list[0].error, "");
assert.ok(list[1].error && list[2].error);
assert.deepEqual(chainOptions([...snap]).map((s) => s.name), ["Alpha", "Bravo", "Charlie", "Delta", "Echo"]);
assert.ok(checkChain({ first: "a", mid: "a", last: "c" }));
assert.ok(checkChain({ first: "a", mid: "", last: "a" }));
assert.ok(checkChain({ first: "", mid: "", last: "a" }));
assert.equal(checkChain({ first: "a", mid: "", last: "c" }), null);

const fresh = [S("a", "Alpha"), S("b", "Bravo"), S("c", "Charlie"), S("d", "Delta")];
const run = async (sel, max, failOn, servers = fresh) => {
  const calls = [];
  let m = max;
  await createChain({
    servers: () => servers,
    maxChain: () => m,
    setMaxChain: async (n) => { calls.push(`max${n}`); m = n; },
    setVia: async (id, via) => { calls.push(`${id}->${via}`); if (failOn === id && via) throw new Error("boom"); },
  }, sel).catch((e) => calls.push(`err:${e.message}`));
  return calls;
};
assert.ok(checkChain({ first: "b", mid: "", last: "d" }, snap).includes("уже идёт через"));
assert.deepEqual(await run({ first: "b", mid: "", last: "d" }, 2, null, snap), ["err:Первый сервер уже идёт через другой сервер"]);
assert.ok(checkChain({ first: "a", mid: "", last: "b" }, snap).includes("другую цепочку"));
assert.ok(checkChain({ first: "d", mid: "b", last: "x" }, snap).includes("Промежуточный"));
// Order as chosen: first = no via, mid.via = first, last.via = mid.
assert.deepEqual(chainList([S("x", "X"), S("y", "Y", { via: "x" }), S("z", "Z", { via: "y" })])[0].hops, ["X", "Y", "Z"]);
assert.deepEqual(await run({ first: "a", mid: "", last: "c" }, 2), ["c->a"]);
assert.deepEqual(await run({ first: "a", mid: "b", last: "c" }, 2), ["max3", "b->a", "c->b"]);
assert.deepEqual(await run({ first: "a", mid: "b", last: "c" }, 1), ["max3", "b->a", "c->b"]);
assert.deepEqual(await run({ first: "a", mid: "b", last: "c" }, 3, "c"), ["b->a", "c->b", "b->null", "err:boom"]);
console.log("chains smoke: ok");
