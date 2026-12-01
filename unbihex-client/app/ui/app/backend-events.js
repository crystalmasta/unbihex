// Events from the backend.
import { onBackendEvent } from "../shared/api/index.js";
import { refresh, store } from "../shared/model/index.js";
import { toast } from "../shared/ui/index.js";
import { askAutostartAdmin } from "../features/elevate/index.js";
import { applyPingResult } from "../features/ping/index.js";
import { serverDownText } from "../entities/server/index.js";
import { announceUpdate } from "../features/app-update/index.js";

export function listenBackend() {
  onBackendEvent("state-changed", () => {
    if (!store.busy) refresh().catch(() => {});
  });
  onBackendEvent("ping-result", (e) => applyPingResult(e.payload));
  onBackendEvent("toast", (e) => toast(String(e.payload), "error"));
  onBackendEvent("autostart-admin", () => askAutostartAdmin());
  onBackendEvent("update-available", (e) => announceUpdate(e.payload));
  onBackendEvent("server-down", (e) => toast(serverDownText(e.payload), "error"));
  onBackendEvent("whitelist", (e) => toast(String(e.payload), "ok"));
}
