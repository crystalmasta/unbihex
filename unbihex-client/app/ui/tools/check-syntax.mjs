// Parses every UI file as an ES module, the way the WebView loads it. `node --check file.js`
// treats a .js file outside a "type": "module" package as CommonJS and can pass code that the
// browser refuses (one bad file stops the whole interface from loading).
import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const files = [];
(function walk(dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      if (e.name !== "tools" && e.name !== "node_modules") walk(p);
    } else if (p.endsWith(".js")) {
      files.push(p);
    }
  }
})(root);

let bad = 0;
for (const f of files) {
  const r = spawnSync(process.execPath, ["--input-type=module", "--check"], { input: readFileSync(f), encoding: "utf8" });
  if (r.status !== 0) {
    bad++;
    console.error(`${relative(root, f)}:\n${(r.stderr || "").trim()}\n`);
  }
}
if (bad) {
  console.error(`UI syntax: ${bad} of ${files.length} files fail to parse as ES modules`);
  process.exit(1);
}
console.log(`UI syntax OK: ${files.length} files`);
