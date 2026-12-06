// Вкладка «Подключение».
import { PROBE_PRESETS } from "../../../entities/settings/index.js";

const probeOptions = PROBE_PRESETS.map((p) => `<option value="${p.url}">${p.label}</option>`).join("");

export const networkMarkup = `          <fieldset data-tab="network">
            <legend>Туннель</legend>
            <label><span class="lbl">MTU туннеля</span><input name="mtu" type="number" min="1280" max="9000" /></label>
            <label class="check"><input name="udp_mux" type="checkbox" /> <span>UDP через одно соединение Mux.Cool<button type="button" class="info-btn" data-info="i-udp-mux" aria-label="Подробнее">ⓘ</button></span></label>
            <p class="info" id="i-udp-mux" hidden>Для VLESS, в том числе Vision. Выключено — своё соединение на каждый адрес. В XHTTP не действует: там UDP и так идёт общим пулом.</p>
            <label><span class="lbl">Длина цепочки серверов<button type="button" class="info-btn" data-info="i-chain" aria-label="Подробнее">ⓘ</button></span>
              <select name="max_chain">
                <option value="1">1 — без цепочек</option>
                <option value="2">2 сервера</option>
                <option value="3">3 сервера</option>
              </select>
            </label>
            <p class="info" id="i-chain" hidden>Каждый лишний сервер добавляет шифрование и задержку. <button type="button" class="link" data-goto="chains">Настроить на экране «Цепочки»</button></p>
          </fieldset>
          <fieldset data-tab="network">
            <legend>Проверка связи<button type="button" class="info-btn" data-info="i-probe" aria-label="Подробнее">ⓘ</button></legend>
            <p class="info" id="i-probe" hidden>Адрес, который запрашивается через сервер: при пинге через прокси («Проверить пинг») и при проверках автовыбора раз в минуту. Ответом считается любой 2xx (204 у generate_204, 200 у Apple); перенаправление или ошибка — нет. Запасной адрес пробуется, если основной не ответил: ответил — сервер жив. HTTP-адреса безопасны для проверки: в запросе нет ваших данных. Время ожидания то же для каждого адреса.</p>
            <label><span class="lbl">Адрес проверки</span>
              <select name="probe_choice">${probeOptions}<option value="custom">Свой адрес…</option></select>
            </label>
            <label id="probe-custom-row" hidden><span class="lbl">Свой адрес (http:// или https://)</span><input name="probe_custom" type="text" spellcheck="false" placeholder="https://example.com/generate_204" /></label>
            <label><span class="lbl">Запасной адрес</span>
              <select name="probe_fallback_choice"><option value="">Нет</option>${probeOptions}<option value="custom">Свой адрес…</option></select>
            </label>
            <label id="probe-fb-custom-row" hidden><span class="lbl">Свой запасной адрес</span><input name="probe_fallback_custom" type="text" spellcheck="false" placeholder="http://cp.cloudflare.com/generate_204" /></label>
          </fieldset>
          <fieldset id="local-proxy" data-tab="network">
            <legend>Локальный прокси</legend>
            <div id="android-proxy" hidden>
              <label class="check"><input name="android_proxy_only" type="checkbox" /> <span>Только прокси, без VPN<button type="button" class="info-btn" data-info="i-proxy-only" aria-label="Подробнее">ⓘ</button></span></label>
              <p class="info" id="i-proxy-only" hidden>Unbihex не включает VPN, а открывает на телефоне SOCKS5/HTTP-прокси на порту ниже. Через него идут только приложения, которым он указан: AdGuard (исходящий прокси), браузер, прокси в настройках Wi-Fi. Остальные приложения работают напрямую и не видят VPN. В AdGuard исключите Unbihex из фильтрации, иначе соединения пойдут по кругу. Действует со следующего подключения.</p>
              <label class="check"><input name="android_proxy_auth" type="checkbox" /> <span>Логин и пароль и для приложений на телефоне<button type="button" class="info-btn" data-info="i-proxy-auth" aria-label="Подробнее">ⓘ</button></span></label>
              <p class="info" id="i-proxy-auth" hidden>Любое приложение на телефоне может подключиться к прокси на 127.0.0.1 и узнать через него адрес сервера. С паролем им это не удастся. Прокси в настройках Wi-Fi пароль не поддерживает: для него выключите.</p>
            </div>
            <div class="row">
              <label><span class="lbl">SOCKS5/HTTP-порт</span><input name="socks_port" type="number" min="1" max="65535" /></label>
              <label class="desktop-only"><span class="lbl">HTTP-порт</span><input name="http_port" type="number" min="1" max="65535" /></label>
            </div>
            <label class="check"><input name="allow_lan" type="checkbox" /> <span>Разрешить подключения из локальной сети</span></label>
            <div class="lan-auth" id="lan-auth" hidden>
              <div class="row">
                <label><span class="lbl">Логин для устройств в сети<button type="button" class="info-btn" data-info="i-lan" aria-label="Подробнее">ⓘ</button></span><input name="lan_username" readonly /></label>
                <label><span class="lbl">Пароль для устройств в сети</span><input name="lan_password" readonly /></label>
              </div>
              <p class="info" id="i-lan" hidden>Устройствам в сети нужен этот логин и пароль; программы на этом компьютере подключаются без пароля (на Android — если выключено «Логин и пароль и для приложений на телефоне»).</p>
              <div class="form-actions">
                <button type="button" class="btn small" id="lan-copy">Копировать</button>
                <button type="button" class="btn small" id="lan-new-password">Новый пароль</button>
              </div>
            </div>
          </fieldset>
`;
