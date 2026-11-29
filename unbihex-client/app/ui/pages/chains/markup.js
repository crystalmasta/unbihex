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
          <div class="panel-title">Создать цепочку</div>${step(0, "Первый сервер (после вас)", "chain-first")}${step(1, "Промежуточный сервер (необязательно)", "chain-mid")}${step(2, "Последний сервер (выход в интернет, его видят сайты)", "chain-last")}
          <div class="chain-path" id="chain-preview"></div>
          <button class="btn primary" id="chain-create">Создать</button>
        </div>
        <div class="panel">
          <div class="panel-title">Ваши цепочки</div>
          <div id="chain-list"></div>
        </div>
      `;
