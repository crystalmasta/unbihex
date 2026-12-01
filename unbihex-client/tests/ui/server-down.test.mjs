import assert from "node:assert/strict";
import test from "node:test";

import { serverDownText } from "../../app/ui/entities/server/down.js";

test("the notice names the server, or the whole auto-select group", () => {
  assert.equal(serverDownText({ since: 1, server_name: "DE-1", pool: false }), "Сервер «DE-1» не отвечает");
  assert.equal(serverDownText({ since: 1, server_name: "", pool: true }), "Ни один сервер автовыбора не отвечает");
});
