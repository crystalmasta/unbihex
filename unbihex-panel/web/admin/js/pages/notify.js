// Notifications (owners): webhooks with their secrets, and the latest deliveries.

import { get, post, patch, del } from '../api.js';
import { h, clear, attempt, toast, modal, confirmDo, table, field, values, date, status, copy } from '../ui.js';

const events = (s) => s.split(',').map((x) => x.trim()).filter(Boolean);

function webhookForm(w, onSave) {
  const form = h('form.form',
    field('URL', 'url', { value: w.url ?? '', required: true, wide: true }),
    field('События через запятую (пусто — все; user. — все события пользователей)', 'events', { value: (w.events || []).join(', '), wide: true }),
    field('Включён', 'enabled', { type: 'checkbox', value: w.enabled ?? true }),
    h('div.row.end.wide', h('button.primary', { type: 'submit' }, 'Сохранить')));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const v = values(form);
    onSave({ url: v.url.trim(), events: events(v.events), enabled: v.enabled });
  });
  return form;
}

export async function render(root) {
  const hooks = h('div');
  const deliveries = h('div');
  root.append(
    h('div.row', h('h1.grow', 'Webhook-и'), h('button.primary', { onclick: () => {
      const close = modal('Новый webhook', webhookForm({}, async (body) => {
        if (await attempt(() => post('/webhooks', body))) { close(); toast('Создан'); load(); }
      }));
    } }, 'Новый webhook')),
    h('div.card', h('div.muted', 'Тело подписано: заголовок x-unbihex-signature = t=время,v1=HMAC-SHA256(секрет, "время.тело"); x-unbihex-delivery — id события для отсева повторов.'), hooks),
    h('h2', 'Последние доставки'),
    h('div.card', deliveries));

  const act = (label, f, cls = 'button') => h(cls, { onclick: async (e) => { e.stopPropagation(); await f(); } }, label);

  async function load() {
    const [list, page] = await Promise.all([attempt(() => get('/webhooks')), attempt(() => get('/deliveries?limit=50'))]);
    if (list) {
      clear(hooks).append(list.length === 0 ? h('div.muted', 'Webhook-ов пока нет') : table([
        ['URL', (w) => h('span.mono', w.url)],
        ['События', (w) => (w.events.length ? w.events.join(', ') : 'все')],
        ['Вкл', (w) => (w.enabled ? 'да' : 'нет')],
        ['', (w) => h('div.row',
          act('Секрет', () => copy(w.secret)),
          act('Тест', async () => { if (await attempt(() => post(`/webhooks/${w.id}/test`)) !== undefined) { toast('Отправлено в очередь'); setTimeout(load, 6000); } }),
          act('Новый секрет', async () => { if (confirmDo('Старый секрет перестанет подписывать сразу. Сменить?') && await attempt(() => patch(`/webhooks/${w.id}`, { rotate_secret: true }))) { toast('Секрет сменён'); load(); } }),
          act('Удалить', async () => { if (confirmDo('Удалить webhook?') && await attempt(() => del(`/webhooks/${w.id}`)) !== undefined) { toast('Удалён'); load(); } }, 'button.danger'))],
      ], list, (w) => {
        const close = modal('Webhook', webhookForm(w, async (body) => {
          if (await attempt(() => patch(`/webhooks/${w.id}`, body))) { close(); toast('Сохранено'); load(); }
        }));
      }));
    }
    if (page) {
      clear(deliveries).append(page.items.length === 0 ? h('div.muted', 'Доставок пока не было') : table([
        ['Когда', (d) => date(d.created_at)],
        ['Канал', (d) => d.channel],
        ['Куда', (d) => h('span.mono', d.target)],
        ['Попыток', (d) => d.attempts],
        ['Итог', (d) => (d.done_at === null ? `ждёт до ${date(d.next_at)}` : d.ok ? h('span.chip.s-active', 'доставлено') : h('span.chip.s-expired', 'не доставлено'))],
        ['Ошибка', (d) => d.last_error ?? ''],
      ], page.items));
    }
  }
  load();
}
