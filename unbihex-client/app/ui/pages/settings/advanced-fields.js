// The "Расширенные" tab (developer mode): the fields, their ranges and hints, and the
// pure checks of the form. Pure: no DOM. The ranges mirror `advanced.rs`, which
// checks them again on save; `def` values are checked against the Rust defaults
// by a test in `client-core`, keep the `key: "…", def: …,` form of each line.

export const ADV_GROUPS = [
  {
    title: "Лимиты ядра",
    info: "Применяются при подключении: если VPN включён, сохранение его перезапустит.",
    fields: [
      { key: "tcp_idle_secs", def: 300, min: 10, max: 86400, label: "Простой TCP, с", hint: "Через сколько секунд без данных ядро закрывает TCP-соединение." },
      { key: "udp_idle_secs", def: 300, min: 10, max: 86400, label: "Простой UDP, с", hint: "То же для UDP-потоков. Игры и звонки молчат подолгу: слишком малое значение рвёт их." },
      { key: "handshake_timeout_secs", def: 10, min: 1, max: 120, label: "Тайм-аут рукопожатия, с", hint: "Сколько ждать ответа сервера при подключении." },
      { key: "max_connections", def: 4096, min: 64, max: 65536, label: "Лимит соединений", hint: "Одновременных соединений; новые сверх лимита отбрасываются." },
      { key: "socket_buffer", def: 0, min: 65536, max: 16777216, zero: true, label: "Буфер сокета, байт", hint: "0 — размер подбирает система (рекомендуется). Иначе это потолок SO_RCVBUF/SO_SNDBUF, не выделение памяти." },
    ],
  },
  {
    title: "Туннель",
    info: "Применяется переподключением. MTU и DNS-серверы остаются на своих вкладках.",
    fields: [
      { key: "fakeip_range", def: "198.18.0.0/15", text: true, label: "Диапазон fake-IP", hint: "IPv4-сеть от /8 до /24, из которой туннель выдаёт адреса на ответы DNS. Не должна пересекаться с адресами туннеля (10.199.233.0/30), частными, loopback, multicast, link-local, CGNAT-диапазонами и адресами серверов; подходит 198.18.0.0/15 и его подсети." },
    ],
  },
  {
    title: "Автовыбор",
    info: "Применяется на лету. Порог задержки — на вкладке «Автовыбор»; адрес проверки — на вкладке «Подключение».",
    fields: [
      { key: "probe_interval_secs", def: 60, min: 5, max: 3600, label: "Интервал проверок, с", hint: "Как часто проверяется каждый сервер группы." },
      { key: "probe_timeout_secs", def: 5, min: 1, max: 60, label: "Тайм-аут проверки, с", hint: "Дольше ответ не ждут: сервер считается не отвечающим." },
      { key: "min_dwell_secs", def: 60, min: 0, max: 86400, label: "Держаться за сервер, с", hint: "Режим «Выбирать с наименьшей задержкой»: здоровый текущий сервер не меняют раньше этого срока. 0 — без паузы." },
      { key: "switch_ratio_percent", def: 70, min: 1, max: 100, label: "Доля задержки для смены, %", hint: "Новый сервер должен иметь не больше этой доли задержки текущего (и быть быстрее хотя бы на 50 мс), чтобы занять его место." },
    ],
  },
  {
    title: "«Сервер не отвечает»",
    info: "Уведомление, когда за окно набирается столько неудачных соединений через сервер. Применяется при подключении.",
    fields: [
      { key: "health_window_secs", def: 30, min: 5, max: 600, label: "Окно, с", hint: "За какой срок считаются сбои." },
      { key: "health_failures", def: 10, min: 2, max: 1000, label: "Число сбоев", hint: "Сколько соединений должно закончиться без единого байта от сервера." },
      { key: "health_notice_mins", def: 5, min: 1, max: 1440, label: "Пауза между уведомлениями, мин", hint: "Чаще одно и то же уведомление не показывается." },
    ],
  },
  {
    title: "Базы правил",
    info: "Адреса баз (.srs и .dat) — на вкладке «Маршрутизация».",
    fields: [
      { key: "geo_update_days", def: 7, min: 1, max: 90, label: "Обновлять не реже, дней", hint: "Интервал автообновления баз правил и списков рекламы (если автообновление включено)." },
    ],
  },
];

// Settings of the tab that live next to the others in the saved data.
export const TOP_FIELDS = [
  { key: "tun_name", def: "unbihex0", hint: "Имя интерфейса туннеля на компьютере: до 15 символов (буквы, цифры, «_», «-», «.»)." },
  { key: "tun_routes", def: true, hint: "Режим TUN: направить весь трафик в туннель и указать системный DNS. Выключено — поднимается только интерфейс, маршруты остаются за вами (роутеры, серверы)." },
  { key: "default_interface", def: null, hint: "Сетевой интерфейс собственных соединений ядра. Пусто — в режиме TUN определяется сам." },
  { key: "default_mark", def: null, min: 1, max: 4294967295, hint: "Linux: SO_MARK собственных соединений ядра, для маршрутизации по fwmark. Пусто — не задана." },
];

export const ADV_FIELDS = ADV_GROUPS.flatMap((g) => g.fields);

export const PATCH_MAX = 64 * 1024;

const FAKEIP_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/;

function fieldProblem(f, v) {
  if (f.text) {
    const m = FAKEIP_RE.exec(String(v ?? "").trim());
    if (!m || m.slice(1, 5).some((o) => Number(o) > 255) || Number(m[5]) < 8 || Number(m[5]) > 24) {
      return `${f.label}: нужна IPv4-сеть вида 198.18.0.0/15 (префикс от /8 до /24)`;
    }
    return null;
  }
  if (typeof v !== "number" || !Number.isInteger(v)) return `${f.label}: нужно целое число`;
  if (f.zero && v === 0) return null;
  if (v < f.min || v > f.max) {
    return `${f.label}: допустимо от ${f.zero ? "0 или " : ""}${f.min} до ${f.max}`;
  }
  return null;
}

// The first problem of the advanced values (an object by key), or null.
export function advancedProblem(adv) {
  for (const f of ADV_FIELDS) {
    const p = fieldProblem(f, adv[f.key]);
    if (p) return p;
  }
  return null;
}

// The problem with the text of a merge patch, or null: empty, or a JSON object.
export function patchProblem(text) {
  const t = (text || "").trim();
  if (!t) return null;
  if (t.length > PATCH_MAX) return `Переопределения конфига: больше ${PATCH_MAX / 1024} КиБ`;
  let v;
  try {
    v = JSON.parse(t);
  } catch (e) {
    return `Переопределения конфига: неверный JSON (${e.message})`;
  }
  if (v === null || typeof v !== "object" || Array.isArray(v)) {
    return "Переопределения конфига: нужен JSON-объект {…}; иное заменило бы весь конфиг";
  }
  return null;
}

// The problem with the interface name, the mark and the patch of the tab.
export function topProblem({ tun_name, default_mark, config_patch }) {
  const name = (tun_name || "").trim();
  if (name.length > 15 || !/^[A-Za-z0-9_.-]*$/.test(name)) {
    return "Имя интерфейса туннеля: до 15 символов, буквы, цифры, «_», «-» и «.»";
  }
  if (default_mark !== null && default_mark !== undefined) {
    const f = TOP_FIELDS.find((x) => x.key === "default_mark");
    if (!Number.isInteger(default_mark) || default_mark < f.min || default_mark > f.max) {
      return `Метка сокетов: целое от ${f.min} до ${f.max} или пусто`;
    }
  }
  return patchProblem(config_patch);
}

// The first problem of the whole tab for `settings`, or null.
export function advancedSettingsProblem(settings) {
  return advancedProblem(settings.advanced || {}) || topProblem(settings);
}

// The tab's values of `settings` at their defaults (what "reset the section" sets).
export function advancedDefaults() {
  const advanced = Object.fromEntries(ADV_FIELDS.map((f) => [f.key, f.def]));
  const top = Object.fromEntries(TOP_FIELDS.map((f) => [f.key, f.def]));
  return { advanced, ...top, config_patch: "" };
}

// Whether a field's form value (a string, or a checkbox's boolean) is its default;
// an empty field means the default.
export function isAdvDefault(def, raw) {
    if (typeof raw === "boolean") {
        return raw === def;
    }

    const t = String(raw ?? "").trim();
    if (t === "") {
        return true;
    }

    if (def === null || def === undefined) {
        return false;
    }

    if (typeof def === "number") {
        return Number(t) === def;
    }

    if (typeof def === "string") {
        return t === String(def);
    }

    return t === String(def);
}
