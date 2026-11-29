// Разметка экрана «Цепочки».
export const chainsMarkup = `
        <header class="view-head">
          <h1>Цепочки</h1>
          <div class="toolbar">
            <button class="btn primary" id="chain-create">Создать цепочку</button>
          </div>
        </header>
        <div class="panel chain-intro">
          <div class="chain-path demo"><span class="hop you">Вы</span><span class="arrow">→</span><span class="hop">Первый сервер</span><span class="arrow">→</span><span class="hop exit">Сервер выхода</span><span class="arrow">→</span><span class="hop net">Интернет</span></div>
          <p class="hint">Сайты видят сервер выхода, первый сервер видит только адрес сервера выхода. Каждый лишний сервер добавляет задержку и шифрование.</p>
          <div class="panel-title chain-len-title">Длина цепочки</div>
          <div class="segmented chain-mode" id="chain-len" role="radiogroup">
            <button data-chain-max="1">Выкл</button>
            <button data-chain-max="2">2 сервера</button>
            <button data-chain-max="3">3 сервера</button>
          </div>
          <p class="hint" id="chain-off-hint" hidden>Цепочки выключены: выберите «2 сервера» или «3 сервера». Уже созданные цепочки ниже не работают.</p>
        </div>
        <div id="chain-list"></div>
      `;
