// The line under "Подключено" (status.reach, issue #68): whether traffic gets
// through the server, apart from the VPN merely running. Null: nothing to show.
export function reachLine(reach, nowSecs) {
  if (!reach) return null;
  const again = reach.checking ? " · проверяю снова…" : "";
  switch (reach.state) {
    case "network_changed":
      return { text: "Сеть сменилась, проверяю связь через сервер…", bad: false };
    case "failing":
      return { text: `Запрос через сервер не прошёл: ${reach.error || "ошибка"}${again}`, bad: true };
    case "checking":
      return { text: "Проверяю связь через сервер…", bad: false };
    case "ok": {
      const age = Math.max(0, nowSecs - (reach.last_ok || nowSecs));
      const when = age < 5 ? "только что" : age < 60 ? `${age} с назад` : `${Math.floor(age / 60)} мин назад`;
      const delay = reach.delay_ms != null && age < 5 ? ` · ${reach.delay_ms} мс` : "";
      return { text: `Связь через сервер есть: ${when}${delay}`, bad: false };
    }
    default:
      return null;
  }
}
