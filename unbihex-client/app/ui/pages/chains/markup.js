// Разметка экрана «Цепочки».
const step = (n, title, id) => `
          <label>${title}
            <div class="chain-pick">
              <select id="${id}"></select>
              <button type="button" class="ping-val" id="chain-ping-${n}" title="Измерить ещё раз"></button>
            </div>
          </label>
          <button type="button" class="btn small chain-cand" id="chain-cand-${n}">Пинг вариантов</button>`;

export const chainsMarkup = `
        <header class="view-head">
          <h1>Цепочки</h1>
        </header>
        <div class="panel chain-form">
          <div class="panel-title">Создать цепочку</div>
          <label>Пул серверов
            <select id="chain-pool"><option value="">Все серверы</option></select>
          </label>
          <input type="search" id="chain-search" placeholder="Поиск по названию" autocomplete="off" aria-label="Поиск по названию">
          <label class="chain-check"><input type="checkbox" id="chain-sort"> Сортировать по пингу</label>
          <div class="chain-tools">
            <button type="button" class="btn small" id="chain-ping-all">Пинг всех шагов</button>
            <button type="button" class="btn small" id="chain-auto">Подобрать автоматически</button>
            <button type="button" class="btn small" id="chain-auto-cancel" hidden>Отмена</button>
          </div>
          <div class="hint" id="chain-auto-status" aria-live="polite"></div>${step(0, "Первый сервер (после вас)", "chain-first")}${step(1, "Промежуточный сервер (необязательно)", "chain-mid")}${step(2, "Последний сервер (выход в интернет, его видят сайты)", "chain-last")}
          <div class="chain-path" id="chain-preview"></div>
          <button class="btn primary" id="chain-create">Создать</button>
        </div>
        <div class="panel">
          <div class="panel-title">Ваши цепочки</div>
          <div id="chain-list"></div>
        </div>
      `;
