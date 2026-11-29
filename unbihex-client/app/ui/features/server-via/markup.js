// Диалог «Через сервер…» одного сервера (цепочка).
export const viaDialogMarkup = `<dialog id="dlg-via">
    <form method="dialog" class="dlg">
      <h2>Через сервер</h2>
      <p class="hint" id="via-server"></p>
      <label>Подключаться
        <select id="via-select"></select>
      </label>
      <p class="hint">Подключение к этому серверу пойдёт через выбранный: выбранный сервер увидит только адрес этого сервера, сайты увидят этот сервер. Применится при следующем подключении.</p>
      <div class="dlg-actions">
        <span class="spacer"></span>
        <button value="cancel" class="btn">Отмена</button>
        <button type="button" class="btn primary" id="via-save">Сохранить</button>
      </div>
    </form>
  </dialog>`;

// Диалог «Создать цепочку» (по шагам: выход, первый сервер, ещё один сервер).
export const chainDialogMarkup = `<dialog id="dlg-chain">
    <form method="dialog" class="dlg chain-dlg">
      <h2 id="chain-title">Создать цепочку</h2>
      <section class="chain-step">
        <div class="chain-step-title">1. Сервер выхода (его увидят сайты)</div>
        <p class="hint" id="chain-exit-fixed" hidden></p>
        <div id="chain-exit-pick">
          <input type="search" id="chain-q" placeholder="Поиск" />
          <div class="pick-list" id="chain-exit-list"></div>
        </div>
      </section>
      <section class="chain-step" id="chain-s2" hidden>
        <div class="chain-step-title">2. Первый сервер (через него пойдёт подключение)</div>
        <div class="pick-list" id="chain-first-list"></div>
      </section>
      <section class="chain-step" id="chain-s3" hidden>
        <div class="chain-step-title">3. Ещё один сервер перед первым (необязательно)</div>
        <div class="pick-list" id="chain-third-list"></div>
      </section>
      <div class="chain-path" id="chain-preview"></div>
      <p class="hint" id="chain-hint" hidden></p>
      <div class="dlg-actions">
        <span class="spacer"></span>
        <button value="cancel" class="btn">Отмена</button>
        <button type="button" class="btn primary" id="chain-save" disabled>Создать</button>
      </div>
    </form>
  </dialog>`;
