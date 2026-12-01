// Вкладка «Расширенные» (режим разработчика): типизированные поля с диапазоном,
// подсказкой и кнопкой «По умолчанию», затем переопределения конфига ядра.
import { ADV_GROUPS, TOP_FIELDS } from "../advanced-fields.js";

const reset = (key) =>
  `<button type="button" class="btn small" data-adv-reset="${key}" title="Вернуть значение по умолчанию">По умолчанию</button>`;

const info = (id) => `<button type="button" class="info-btn" data-info="${id}" aria-label="Подробнее">ⓘ</button>`;

function numberField(f) {
  const range = f.text
    ? ""
    : ` min="${f.zero ? 0 : f.min}" max="${f.max}" step="1"`;
  const input = f.text
    ? `<input name="adv_${f.key}" type="text" inputmode="decimal" spellcheck="false" placeholder="${f.def}" />`
    : `<input name="adv_${f.key}" type="number"${range} placeholder="${f.def}" />`;
  return `            <div class="adv-field">
              <label><span class="lbl">${f.label}${info(`i-adv-${f.key}`)}</span>${input}</label>
              ${reset(f.key)}
            </div>
            <p class="info" id="i-adv-${f.key}" hidden>${f.hint} Допустимо: ${f.text ? "IPv4-сеть /8–/24 вне частных и служебных диапазонов" : `${f.zero ? "0 или " : ""}${f.min}–${f.max}`}; по умолчанию ${f.def === 0 ? "0" : f.def}.</p>`;
}

function group(g, n) {
  return `          <fieldset data-tab="advanced">
            <legend>${g.title}</legend>
            <p class="hint">${g.info}</p>
${g.fields.map(numberField).join("\n")}${n === 1 ? tunnelExtra : ""}
          </fieldset>`;
}

// The tunnel group also holds the settings that are saved beside the rest.
const [tunName, tunRoutes, defIface, defMark] = TOP_FIELDS;
const tunnelExtra = `
            <div class="adv-field">
              <label><span class="lbl">Имя интерфейса туннеля${info("i-adv-tun_name")}</span><input name="tun_name" type="text" maxlength="15" spellcheck="false" placeholder="${tunName.def}" /></label>
              ${reset("tun_name")}
            </div>
            <p class="info" id="i-adv-tun_name" hidden>${tunName.hint}</p>
            <div class="adv-field">
              <label class="check"><input name="tun_routes" type="checkbox" /> <span>Направлять весь трафик в туннель${info("i-adv-tun_routes")}</span></label>
              ${reset("tun_routes")}
            </div>
            <p class="info" id="i-adv-tun_routes" hidden>${tunRoutes.hint}</p>
            <div class="adv-field">
              <label><span class="lbl">Интерфейс для собственных соединений${info("i-adv-default_interface")}</span><input name="default_interface" type="text" spellcheck="false" placeholder="определяется сам" /></label>
              ${reset("default_interface")}
            </div>
            <p class="info" id="i-adv-default_interface" hidden>${defIface.hint}</p>
            <div class="adv-field">
              <label><span class="lbl">Метка сокетов (fwmark), Linux${info("i-adv-default_mark")}</span><input name="default_mark" type="number" min="${defMark.min}" max="${defMark.max}" step="1" placeholder="не задана" /></label>
              ${reset("default_mark")}
            </div>
            <p class="info" id="i-adv-default_mark" hidden>${defMark.hint}</p>
            <p class="hint" id="adv-net-now"></p>
            <div class="form-actions"><button type="button" class="btn small" data-tab-goto="network">MTU — «Подключение»</button><button type="button" class="btn small" data-tab-goto="dns">DNS-серверы</button></div>`;

export const advancedMarkup = `${ADV_GROUPS.map(group).join("\n")}
          <fieldset data-tab="advanced">
            <legend>Адреса баз правил</legend>
            <p class="hint" id="adv-geo-urls"></p>
            <div class="form-actions"><button type="button" class="btn small" data-tab-goto="routing">Изменить на «Маршрутизации»</button></div>
          </fieldset>
          <fieldset data-tab="advanced">
            <legend>Переопределения конфига ядра (JSON)${info("i-adv-patch")}</legend>
            <p class="info" id="i-adv-patch" hidden>JSON-патч по RFC 7396 накладывается на конфиг, который клиент собирает из настроек, перед каждым запуском: объекты сливаются по ключам, <code>null</code> удаляет ключ, массивы и значения заменяются целиком. Конфиг и результат проходят проверку ядра; при ошибке настройки не сохраняются. Вне режима разработчика патч не применяется. Клиентские механизмы вне конфига ядра (маршруты в обход сервера, системный DNS, правила туннеля) патчем не отключаются, но маршруты в обход сервера строятся по адресам серверов из итогового конфига.</p>
            <div class="warn"><span>Изменения могут ослабить защиту (Kill Switch, маршрутизацию): например, <code>route.final</code> со значением <code>direct</code> пустит трафик мимо сервера.</span></div>
            <textarea name="config_patch" rows="8" spellcheck="false" placeholder='{"limits": {"max_connections": 8192}}'></textarea>
            <p class="hint" id="patch-status"></p>
            <p class="hint" id="patch-warnings" hidden style="color: var(--bad)"></p>
            <div class="form-actions">
              <button type="button" class="btn" id="patch-preview">Показать итоговый конфиг</button>
              <button type="button" class="btn" id="patch-hide" hidden>Скрыть</button>
              <button type="button" class="btn small" data-adv-reset="config_patch">Очистить</button>
            </div>
            <pre class="update-notes" id="patch-result" hidden></pre>
          </fieldset>
          <fieldset data-tab="advanced">
            <legend>Сброс раздела</legend>
            <div class="form-actions">
              <button type="button" class="btn danger" id="adv-reset-all">Сбросить «Расширенные»</button>
            </div>
          </fieldset>`;
