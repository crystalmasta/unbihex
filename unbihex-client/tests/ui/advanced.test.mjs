import assert from "node:assert/strict";
import test from "node:test";

import {
  ADV_FIELDS,
  TOP_FIELDS,
  advancedDefaults,
  advancedProblem,
  advancedSettingsProblem,
  patchProblem,
  topProblem,
} from "../../app/ui/pages/settings/advanced-fields.js";
import {
  CUSTOM_PROBE,
  DEFAULT_PROBE_URL,
  PROBE_PRESETS,
  probeChoice,
  probeSettingsProblem,
  probeUrlProblem,
  probeValue,
} from "../../app/ui/entities/settings/probe.js";

test("the defaults of the tab pass every check", () => {
  const d = advancedDefaults();
  assert.equal(advancedProblem(d.advanced), null);
  assert.equal(advancedSettingsProblem(d), null);
  assert.equal(d.config_patch, "");
  assert.equal(d.tun_routes, true);
  assert.equal(d.default_mark, null);
});

test("every number field is refused outside its range and accepted on its edges", () => {
  for (const f of ADV_FIELDS.filter((x) => !x.text)) {
    const at = (v) => advancedProblem({ ...advancedDefaults().advanced, [f.key]: v });
    assert.equal(at(f.min), null, `${f.key} min`);
    assert.equal(at(f.max), null, `${f.key} max`);
    assert.match(at(f.max + 1), /допустимо/, `${f.key} above`);
    if (f.min > 0 && !f.zero) assert.match(at(f.min - 1), /допустимо/, `${f.key} below`);
    assert.match(at(NaN), /целое/, `${f.key} blank`);
    assert.match(at(1.5), /целое/, `${f.key} fraction`);
  }
});

test("a zero socket buffer means the system decides", () => {
  const at = (v) => advancedProblem({ ...advancedDefaults().advanced, socket_buffer: v });
  assert.equal(at(0), null);
  assert.match(at(1000), /допустимо от 0 или 65536/);
});

test("the fake IP range must be an IPv4 network from /8 to /24", () => {
  const at = (v) => advancedProblem({ ...advancedDefaults().advanced, fakeip_range: v });
  assert.equal(at("198.18.0.0/16"), null);
  assert.equal(at("198.18.0.0/24"), null);
  for (const bad of ["", "198.18.0.0", "198.18.0.0/25", "198.18.0.0/7", "300.1.1.1/16", "::1/64", "a.b.c.d/8"]) {
    assert.match(at(bad), /IPv4-сеть/, bad);
  }
});

test("the interface name and the socket mark are checked", () => {
  const ok = { tun_name: "unbihex0", default_mark: null, config_patch: "" };
  assert.equal(topProblem(ok), null);
  assert.equal(topProblem({ ...ok, tun_name: "" }), null, "empty: the default name");
  assert.match(topProblem({ ...ok, tun_name: "a".repeat(16) }), /15 символов/);
  assert.match(topProblem({ ...ok, tun_name: "my tun" }), /15 символов/);
  assert.equal(topProblem({ ...ok, default_mark: 4294967295 }), null);
  for (const m of [0, -1, 4294967296, 1.5, NaN]) assert.match(topProblem({ ...ok, default_mark: m }), /Метка/, String(m));
});

test("the config patch must be a small JSON object", () => {
  assert.equal(patchProblem(""), null);
  assert.equal(patchProblem("  \n"), null);
  assert.equal(patchProblem('{"limits":{"max_connections":100},"route":{"final":null}}'), null);
  assert.match(patchProblem("{"), /неверный JSON/);
  for (const bad of ["[1]", "null", "7", '"x"']) assert.match(patchProblem(bad), /JSON-объект/, bad);
  assert.match(patchProblem(`{"a":"${"x".repeat(70000)}"}`), /больше 64 КиБ/);
});

test("the tab is checked as a whole, the advanced values first", () => {
  const d = advancedDefaults();
  assert.match(advancedSettingsProblem({ ...d, advanced: { ...d.advanced, tcp_idle_secs: 1 }, config_patch: "{" }), /Простой TCP/);
  assert.match(advancedSettingsProblem({ ...d, config_patch: "{" }), /JSON/);
});

test("the reset values cover every field of the tab", () => {
  const d = advancedDefaults();
  assert.deepEqual(Object.keys(d.advanced).sort(), ADV_FIELDS.map((f) => f.key).sort());
  for (const f of TOP_FIELDS) assert.ok(f.key in d, f.key);
});

test("the probe presets are the documented ones, Google first", () => {
  assert.equal(PROBE_PRESETS[0].url, DEFAULT_PROBE_URL);
  assert.deepEqual(
    PROBE_PRESETS.map((p) => p.url),
    [
      "http://www.gstatic.com/generate_204",
      "https://www.gstatic.com/generate_204",
      "https://cp.cloudflare.com/generate_204",
      "http://cp.cloudflare.com/generate_204",
      "http://edge-http.microsoft.com/captiveportal/generate_204",
      "https://connectivitycheck.grapheneos.network/generate_204",
      "http://captive.apple.com/hotspot-detect.html",
    ],
  );
  for (const p of PROBE_PRESETS) assert.equal(probeUrlProblem(p.url), null, p.url);
});

test("a saved address maps to its choice, the empty one to the default", () => {
  assert.equal(probeChoice(""), DEFAULT_PROBE_URL);
  assert.equal(probeChoice(undefined), DEFAULT_PROBE_URL);
  assert.equal(probeChoice("http://captive.apple.com/hotspot-detect.html"), "http://captive.apple.com/hotspot-detect.html");
  assert.equal(probeChoice("https://example.com/ping"), CUSTOM_PROBE);
  assert.equal(probeValue(CUSTOM_PROBE, "  https://example.com/ping "), "https://example.com/ping");
  assert.equal(probeValue(DEFAULT_PROBE_URL, "ignored"), DEFAULT_PROBE_URL);
  assert.equal(probeValue("", "ignored"), "", "no fallback");
});

test("a typed probe address is http or https with a host and no login", () => {
  for (const ok of ["https://example.com/x", "http://127.0.0.1:8080/ping?a=1", "http://[::1]/x"]) {
    assert.equal(probeUrlProblem(ok), null, ok);
  }
  for (const bad of ["", "   ", "example.com", "ftp://example.com/", "file:///etc/passwd", "javascript:alert(1)", "http://u:p@example.com/", `https://e.com/${"a".repeat(600)}`]) {
    assert.notEqual(probeUrlProblem(bad), null, bad);
  }
});

test("the pair of probe addresses names which one is wrong", () => {
  assert.equal(probeSettingsProblem(DEFAULT_PROBE_URL, ""), null);
  assert.equal(probeSettingsProblem(DEFAULT_PROBE_URL, "http://cp.cloudflare.com/generate_204"), null);
  assert.match(probeSettingsProblem("nope", ""), /^Проверка связи/);
  assert.match(probeSettingsProblem(DEFAULT_PROBE_URL, "nope"), /^Запасной адрес/);
});

test("a field is default when empty or equal to its default", async () => {
  const { isAdvDefault } = await import("../../app/ui/pages/settings/advanced-fields.js");
  const cases = [
    [300, "300", true], [300, "", true], [300, "301", false], [0, "0", true],
    ["198.18.0.0/15", "198.18.0.0/15 ", true], ["198.18.0.0/15", "10.0.0.0/8", false],
    [null, "", true], [null, "eth0", false], [true, true, true], [true, false, false],
  ];
  for (const [def, raw, want] of cases) assert.equal(isAdvDefault(def, raw), want, `${def} ${raw}`);
});
