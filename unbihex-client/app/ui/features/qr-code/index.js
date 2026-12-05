// QR codes (issue #85): a server or subscription shown as a QR code.
import { $ } from "../../shared/lib/index.js";
import { mountDialog, toast } from "../../shared/ui/index.js";
import { qrSvg } from "../../shared/api/index.js";

const markup = `<dialog id="dlg-qr">
    <div class="dlg">
      <h2 id="qr-title"></h2>
      <div class="qr-box" id="qr-box"></div>
      <p class="hint reason">В QR-коде ключи доступа: показывайте его только тем, кому доверяете.</p>
      <div class="dlg-actions">
        <span class="spacer"></span>
        <button type="button" class="btn" id="qr-close">Закрыть</button>
      </div>
    </div>
  </dialog>`;

export function mountQrDialog() {
  mountDialog(markup);
  $("#qr-close").addEventListener("click", function() {
    $("#dlg-qr").close();
  });
}

export async function openQrDialog(title, text) {
  try {
    const svg = await qrSvg(text);
    $("#qr-title").textContent = title;
    $("#qr-box").innerHTML = svg;
    $("#dlg-qr").showModal();
  } catch (e) {
    toast(String(e), "error");
  }
}
