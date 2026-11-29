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
