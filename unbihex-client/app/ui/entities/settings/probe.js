// The address server tests and auto-select checks request through a server
// ("Проверка связи"). Pure: the presets and the check of a typed address.

export const DEFAULT_PROBE_URL = "http://www.gstatic.com/generate_204";

// Ready choices; the first is the default. Any 2xx answer counts (204 from
// generate_204, 200 from Apple's page).
export const PROBE_PRESETS = [
  { url: DEFAULT_PROBE_URL, label: "Google (gstatic.com), HTTP (без TLS, чистая задержка)" },
  { url: "https://www.gstatic.com/generate_204", label: "Google (gstatic.com), HTTPS" },
  { url: "https://cp.cloudflare.com/generate_204", label: "Cloudflare, HTTPS" },
  { url: "http://cp.cloudflare.com/generate_204", label: "Cloudflare, HTTP (без TLS, чистая задержка)" },
  { url: "http://edge-http.microsoft.com/captiveportal/generate_204", label: "Microsoft, HTTP" },
  { url: "https://connectivitycheck.grapheneos.network/generate_204", label: "GrapheneOS, HTTPS" },
  { url: "http://captive.apple.com/hotspot-detect.html", label: "Apple, HTTP (отвечает 200)" },
];

export const CUSTOM_PROBE = "custom";
const MAX_URL = 512;

// The select value for a saved address: its preset, or "custom".
export function probeChoice(url) {
  const u = (url || "").trim();
  if (!u) return DEFAULT_PROBE_URL;
  return PROBE_PRESETS.some((p) => p.url === u) ? u : CUSTOM_PROBE;
}

// The problem with a typed address, or null when it is fine: http or https, a
// host, no login, not absurdly long.
export function probeUrlProblem(url) {
  const s = (url || "").trim();
  if (!s) return "укажите адрес";
  if (s.length > MAX_URL) return "слишком длинный адрес";
  let u;
  try {
    u = new URL(s);
  } catch {
    return "нужен адрес вида https://example.com/путь";
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return "нужен адрес http:// или https://";
  if (!u.hostname) return "нет имени сервера";
  if (u.username || u.password) return "логин и пароль в адресе не нужны";
  return null;
}

// The address to save from the form's choice, the typed one and whether the
// fallback is meant ("" for none).
export function probeValue(choice, custom) {
  return choice === CUSTOM_PROBE ? (custom || "").trim() : choice;
}

// The first problem of the pair, as a message, or null.
export function probeSettingsProblem(url, fallback) {
  const main = probeUrlProblem(url);
  if (main) return `Проверка связи: ${main}`;
  if ((fallback || "").trim()) {
    const fb = probeUrlProblem(fallback);
    if (fb) return `Запасной адрес проверки: ${fb}`;
  }
  return null;
}
