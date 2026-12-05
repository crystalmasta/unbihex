// "Добавить": a subscription link, server links or a config file of another client.
import { addInput, qrDecode, scanQr } from "../../shared/api/index.js";
import { $, emit, onDataClick } from "../../shared/lib/index.js";
import { refresh, store } from "../../shared/model/index.js";
import { mountDialog, toast } from "../../shared/ui/index.js";
import { addDialogMarkup } from "./markup.js";

export function openAddDialog() {
  $("#add-text").value = "";
  $("#add-qr-scan").hidden = !(store.S && store.S.platform === "android");
  $("#dlg-add").showModal();
}

export function mountAddInput() {
  mountDialog(addDialogMarkup);
  // Any button marked data-open="add" opens the dialog.
  onDataClick("data-open", (t) => {
    if (t.dataset.open === "add") openAddDialog();
  });

  $("#add-paste").addEventListener("click", async () => {
    try {
      $("#add-text").value = await navigator.clipboard.readText();
    } catch {
      toast("Буфер обмена недоступен — вставьте вручную (Ctrl+V)");
    }
  });
  // A config file from another client (Xray / sing-box JSON) or a list of links.
  $("#add-open").addEventListener("click", () => $("#add-file").click());
  $("#add-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    e.target.value = "";
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) {
      toast("Файл больше 5 МБ — это не похоже на конфиг", "error");
      return;
    }
    try {
      $("#add-text").value = await file.text();
    } catch (err) {
      toast(`Не удалось прочитать файл: ${err}`, "error");
    }
  });
  $("#add-submit").addEventListener("click", submit);
  mountQrInput();
}

// QR codes (issue #85): their text goes into the field, "Добавить" adds it as usual.
function mountQrInput() {
  const append = (text) => {
    const area = $("#add-text");
    const old = area.value.trim();
    area.value = old ? `${old}\n${text}` : text;
  };
  $("#add-qr-image").addEventListener("click", () => $("#add-qr-file").click());
  $("#add-qr-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    e.target.value = "";
    if (!file) return;
    try {
      append(await readQrFromFile(file));
    } catch (err) {
      toast(String(err && err.message ? err.message : err), "error");
    }
  });
  $("#add-qr-scan").addEventListener("click", async () => {
    try {
      const text = await scanQr();
      if (text) append(text);
    } catch (err) {
      toast(String(err), "error");
    }
  });
}

async function submit() {
  const text = $("#add-text").value.trim();
  if (!text) return;
  const btn = $("#add-submit");
  btn.disabled = true;
  btn.textContent = "Загрузка…";
  try {
    const r = await addInput(text);
    $("#dlg-add").close();
    const parts = [];
    if (r.subscriptions) parts.push(`подписок: ${r.subscriptions}`);
    if (r.servers) parts.push(`серверов: ${r.servers}`);
    toast(`Добавлено ${parts.join(", ") || "0"}`, "ok");
    if (r.errors.length) toast(r.errors.join("; "), "error");
    emit("navigate", "servers");
  } catch (e) {
    toast(String(e), "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Добавить";
    refresh();
  }
}

// A picture's QR codes, one text per line.
async function readQrFromFile(file) {
  if (file.size > 8 * 1024 * 1024) {
    throw new Error("Картинка больше 8 МБ");
  }
  const reader = new FileReader();
  const dataUrl = await new Promise((resolve, reject) => {
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error("Не удалось прочитать картинку"));
    reader.readAsDataURL(file);
  });

  const base64Data = dataUrl.slice(dataUrl.indexOf(",") + 1);
  const texts = await qrDecode(base64Data);
  return texts.join("\n");
}
