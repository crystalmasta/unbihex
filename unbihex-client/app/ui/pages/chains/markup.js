// Разметка экрана «Цепочки».
export const chainsMarkup = `
        <header class="view-head">
          <h1>Цепочки</h1>
        </header>
        <div class="panel chain-form">
          <div class="panel-title">Создать цепочку</div>
          <label>Первый сервер (после вас)
            <select id="chain-first"></select>
          </label>
          <label>Промежуточный сервер (необязательно)
            <select id="chain-mid"></select>
          </label>
          <label>Последний сервер (выход в интернет, его видят сайты)
            <select id="chain-last"></select>
          </label>
          <div class="chain-path" id="chain-preview"></div>
          <button class="btn primary" id="chain-create">Создать</button>
        </div>
        <div class="panel">
          <div class="panel-title">Ваши цепочки</div>
          <div id="chain-list"></div>
        </div>
      `;
