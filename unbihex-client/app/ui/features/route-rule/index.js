// Routing rules from the connection journal (issue #69): a domain or IP goes to
// one of the lists "через VPN", "напрямую" or "блок" and out of the other two.
import { $ } from "../../shared/lib/index.js";
import { mountDialog, toast } from "../../shared/ui/index.js";
import { saveSettings } from "../../shared/api/index.js";
import { refresh, store } from "../../shared/model/index.js";

/**
 * Pure: settings with `value` in list `kind` ("proxy" | "direct" | "block") and in no other of the three lists.
 * @param {object} settings
 * @param {string} value
 * @param {"proxy" | "direct" | "block"} kind
 * @returns {object} New settings object
 */
export function withRouteRule(settings, value, kind) {
    const newSettings = { ...settings };

    const lists = {
        proxy: newSettings.proxy_list || [],
        direct: newSettings.direct_list || [],
        block: newSettings.block_list || [],
    };

    const key = value.trim().toLowerCase();
    const valueTrimmed = value.trim();

    // Filter out existing entries that match the key (case-insensitive)
    lists.proxy = lists.proxy.filter(x => x.trim().toLowerCase() !== key);
    lists.direct = lists.direct.filter(x => x.trim().toLowerCase() !== key);
    lists.block = lists.block.filter(x => x.trim().toLowerCase() !== key);

    // Append the new value (original case) to the correct list
    const listMap = {
        proxy: lists.proxy,
        direct: lists.direct,
        block: lists.block,
    };

    if (listMap[kind]) {
        listMap[kind].push(valueTrimmed);
    }

    newSettings.proxy_list = listMap.proxy;
    newSettings.direct_list = listMap.direct;
    newSettings.block_list = listMap.block;

    return newSettings;
}

/**
 * Mounts the dialog once (call at app start).
 */
export function mountRouteRuleDialog() {
    const dialogHtml = `
        <dialog id="dlg-route-rule">
            <div class="dlg">
                <h2>Правило маршрутизации</h2>
                <label><span class="lbl">Домен или IP</span><input id="rr-value" type="text" spellcheck="false"></label>
                <label><span class="lbl">Куда</span><select id="rr-kind">
                    <option value="proxy">Всегда через VPN</option>
                    <option value="direct">Всегда напрямую</option>
                    <option value="block">Блокировать</option>
                </select></label>
                <p class="hint">Домен действует и на поддомены. Изменение применится к новым соединениям.</p>
                <div class="dlg-actions">
                    <span class="spacer"></span>
                    <button type="button" class="btn" id="rr-cancel">Отмена</button>
                    <button type="button" class="btn primary" id="rr-save">Сохранить</button>
                </div>
            </div>
        </dialog>
    `;
    mountDialog(dialogHtml);

    // Event listeners for the dialog
    $("#rr-cancel").addEventListener("click", () => $("#dlg-route-rule").close());
    $("#rr-save").addEventListener("click", async () => {
        const value = $("#rr-value").value.trim();
        const kind = $("#rr-kind").value;

        if (!value) {
            toast("Укажите домен или IP", "error");
            return;
        }

        const label = { proxy: "через VPN", direct: "напрямую", block: "блок" }[kind];
        const save = $("#rr-save");
        save.disabled = true;

        try {
            await saveSettings(withRouteRule(store.S.data.settings, value, kind));
            $("#dlg-route-rule").close();
            toast(`Правило добавлено: ${value} → ${label}`);
            await refresh();
        } catch (e) {
            toast(String(e), "error");
        } finally {
            save.disabled = false;
        }
    });
}

/**
 * Opens the dialog for a host name or an IP, with `kind` preselected.
 * @param {string} target
 * @param {"proxy" | "direct" | "block"} kind
 */
export function openRouteRuleDialog(target, kind) {
    // An address becomes a one-host network; a name loses a leading "www.".
    let value = String(target || "").replace(/^\[|\]$/g, "");
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) value += "/32";
    else if (value.includes(":")) value += "/128";
    else value = value.replace(/^www\./i, "");
    $("#rr-value").value = value;
    $("#rr-kind").value = kind;
    $("#dlg-route-rule").showModal();
}
