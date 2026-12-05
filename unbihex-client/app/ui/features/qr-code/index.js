// QR codes (issue #85): a server or subscription shown as a QR code, and QR codes read from a picture or the camera.
import { $ } from "../../shared/lib/index.js";
import { mountDialog, toast } from "../../shared/ui/index.js";
import { invoke } from "../../shared/api/tauri.js";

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
    const svg = await invoke("qr_svg", { text });
    $("#qr-title").textContent = title;
    $("#qr-box").innerHTML = svg;
    $("#dlg-qr").showModal();
  } catch (e) {
    toast(String(e), "error");
  }
}

export async function readQrFromFile(file) {
  if (file.size > 8 * 1024 * 1024) {
    throw new Error("Картинка больше 8 МБ");
  }
  const reader = new FileReader();
  const dataUrl = await new Promise((resolve, reject) => {
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error("Не удалось прочитать картинку"));
    reader.readAsDataURL(file);
  });

  const base64Data = dataUrl.split(",")[1];
  const texts = await invoke("qr_decode", {
    data: base64Data
  });
  return texts.join("\n");
}

export async function scanQrWithCamera() {
  return invoke("scan_qr");
}
