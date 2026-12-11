// Users: search and filters, pages, create and edit, and everything one can do to a user
// (links, devices, plan queue, traffic history, reset, new keys, extend, delete).

import { get, post, patch, del } from '../api.js';
import {
  h, clear, attempt, toast, modal, confirmDo, table, field, values, num, bytes, gbToBytes, bytesToGb,
  date, day, dateInput, fromDateInput, status, usageBar, chart, copy, svgImage,
} from '../ui.js';

const PAGE = 50;
const STATUSES = [['', 'все'], ['active', 'активные'], ['on_hold', 'ждут подключения'], ['limited', 'без трафика'], ['expired', 'истёкшие'], ['disabled', 'отключённые']];
const SORTS = [['id_desc', 'новые'], ['id', 'старые'], ['username', 'по имени'], ['expire_at', 'по сроку'], ['used_traffic_desc', 'по трафику'], ['online_at_desc', 'по онлайну']];
const RESETS = [['no_reset', 'без сброса'], ['day', 'день'], ['week', 'неделя'], ['month', 'месяц'], ['year', 'год']];

/** The fields both forms share; `u` is the user or `{}`. */
function limitFields(u, plans) {
  return [
    field('Тариф (заменяет лимиты ниже)', 'plan_id', { options: [['', '—'], ...plans.map((p) => [p.id, p.name])], value: u.plan_id ?? '' }),
    field('Трафик, ГБ (пусто — без лимита)', 'data_limit', { type: 'number', step: 'any', value: bytesToGb(u.data_limit) }),
    field('Сброс трафика', 'reset_strategy', { options: RESETS, value: u.reset_strategy || 'no_reset' }),
    field('Действует до (пусто — бессрочно)', 'expire_at', { type: 'date', value: dateInput(u.expire_at) }),
    field('Устройств', 'device_limit', { type: 'number', value: u.device_limit ?? '' }),
    field('IP одновременно', 'ip_limit', { type: 'number', value: u.ip_limit ?? '' }),
    field('Удалить через дней после окончания', 'auto_delete_days', { type: 'number', value: u.auto_delete_days ?? '' }),
    field('Telegram ID (вход в портал, уведомления)', 'telegram_id', { type: 'number', value: u.telegram_id ?? '' }),
    field('Заметка', 'note', { type: 'textarea', value: u.note ?? '', wide: true }),
  ];
}

function createForm(plans, onSave) {
  const form = h('form.form',
    field('Имя', 'username', { required: true }),
    ...limitFields({}, plans),
    field('Ждать первого подключения, дней (on_hold)', 'on_hold_days', { type: 'number' }),
    field('Создать отключённым', 'disabled', { type: 'checkbox' }),
    h('div.row.end.wide', h('button.primary', { type: 'submit' }, 'Создать')));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const v = values(form);
    const holdDays = num(v.on_hold_days);
    onSave({
      username: v.username.trim(),
      plan_id: num(v.plan_id),
      data_limit: gbToBytes(v.data_limit),
      reset_strategy: v.reset_strategy,
      expire_at: holdDays ? null : fromDateInput(v.expire_at),
      on_hold_duration: holdDays ? holdDays * 86400 : null,
      device_limit: num(v.device_limit),
      ip_limit: num(v.ip_limit),
      auto_delete_days: num(v.auto_delete_days),
      telegram_id: num(v.telegram_id),
      note: v.note || null,
      disabled: v.disabled,
    });
  });
  return form;
}

function editForm(u, plans, onSave) {
  const fields = limitFields(u, plans).slice(1); // the plan is changed apart, with its own rules
  const form = h('form.form', ...fields,
    field('Отключён', 'disabled', { type: 'checkbox', value: u.status === 'disabled' }),
    h('div.row.end.wide', h('button.primary', { type: 'submit' }, 'Сохранить')));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const v = values(form);
    onSave({
      data_limit: gbToBytes(v.data_limit),
      reset_strategy: v.reset_strategy,
      expire_at: fromDateInput(v.expire_at),
      device_limit: num(v.device_limit),
      ip_limit: num(v.ip_limit),
      auto_delete_days: num(v.auto_delete_days),
      telegram_id: num(v.telegram_id),
      note: v.note || null,
      disabled: v.disabled,
    });
  });
  return form;
}

/** Everything about one user, in a modal. */
async function openUser(id, plans, reload) {
  const body = h('div');
  const close = modal('Пользователь', body);
  const done = (text) => { toast(text); reload(); draw(); };

  async function draw() {
    const u = await attempt(() => get(`/users/${id}`));
    if (!u) { close(); return; }
    const [subs, devices, queue, usage] = await Promise.all([
      attempt(() => get(`/users/${id}/subscriptions`)),
      attempt(() => get(`/users/${id}/devices`)),
      attempt(() => get(`/users/${id}/plans`)),
      attempt(() => get(`/users/${id}/usage?days=30`)),
    ]);
    const plan = plans.find((p) => p.id === u.plan_id);
    clear(body).append(
      h('div.row', h('h2.grow', u.username), status(u.status)),
      h('div.stats',
        h('div.stat', h('div.v', `${bytes(u.used_traffic)} / ${bytes(u.data_limit)}`), h('div.k', 'Трафик'), usageBar(u.used_traffic, u.data_limit)),
        h('div.stat', h('div.v', u.expire_at ? day(u.expire_at) : (u.status === 'on_hold' ? 'после подключения' : '∞')), h('div.k', 'Срок')),
        h('div.stat', h('div.v', date(u.online_at)), h('div.k', 'Был онлайн')),
        h('div.stat', h('div.v', plan ? plan.name : '—'), h('div.k', 'Тариф'))),
      h('div.muted', `Всего трафика: ${bytes(u.lifetime_traffic)} · создан ${date(u.created_at)}`,
        u.next_reset_at ? ` · сброс ${date(u.next_reset_at)}` : '', u.delete_at ? ` · удалится ${date(u.delete_at)}` : ''),

      h('h2', 'Ссылки подписки'),
      h('div', subs && subs.links.length ? subs.links.map((l) => h('div.row', h('span.mono.grow', l), h('button', { onclick: () => copy(l) }, 'Копировать'))) : h('div.muted', 'Нет ссылок')),
      h('div.row',
        h('button', { onclick: async () => {
          const q = await attempt(() => get(`/users/${id}/subscriptions/qr`));
          if (q) modal('QR-код подписки', h('div', svgImage(q.svg, 280), h('div.mono', q.link)));
        } }, 'QR-код'),
        h('button', { onclick: async () => {
          if (confirmDo('Старые ссылки перестанут работать. Перевыпустить?') && await attempt(() => post(`/users/${id}/subscriptions/reissue`))) done('Новая ссылка готова');
        } }, 'Перевыпустить ссылку')),

      h('h2', 'Действия'),
      h('div.row',
        h('button', { onclick: async () => { if (await attempt(() => post(`/users/${id}/reset`))) done('Трафик сброшен'); } }, 'Сбросить трафик'),
        h('button', { onclick: async () => {
          const days = num(window.prompt('Сколько дней добавить (можно отрицательное)?', '30'));
          if (days && await attempt(() => post('/users/bulk', { ids: [id], action: 'add_days', days })) !== undefined) done('Срок изменён');
        } }, 'Продлить'),
        h('button', { onclick: async () => {
          const gb = window.prompt('Сколько ГБ добавить (можно отрицательное)?', '10');
          if (gb && await attempt(() => post('/users/bulk', { ids: [id], action: 'add_traffic', bytes: gbToBytes(gb) })) !== undefined) done('Трафик изменён');
        } }, 'Добавить трафик'),
        h('button', { onclick: async () => {
          const p = window.prompt('Пароль для входа в портал (от 8 символов; пусто — убрать):', '');
          if (p === null) return;
          if (await attempt(() => post(`/users/${id}/portal-password`, { password: p || null })) !== undefined) toast(p ? 'Пароль портала задан' : 'Пароль портала убран');
        } }, 'Пароль портала'),
        h('button', { onclick: async () => {
          if (confirmDo('Новые ключи: клиенту нужно обновить подписку. Продолжить?') && await attempt(() => post(`/users/${id}/revoke`))) done('Ключи заменены');
        } }, 'Новые ключи'),
        h('button.danger', { onclick: async () => {
          if (confirmDo(`Удалить ${u.username}? Это нельзя отменить.`) && await attempt(() => del(`/users/${id}`)) !== undefined) { close(); toast('Удалён'); reload(); }
        } }, 'Удалить')),

      h('h2', 'Тариф'),
      h('div.row',
        h('select', { id: 'set-plan' }, plans.map((p) => h('option', { value: p.id }, p.name))),
        h('label', h('span', 'перенести остаток'), h('input', { type: 'checkbox', id: 'carry' })),
        h('button', { onclick: async () => {
          const planId = num(body.querySelector('#set-plan').value);
          const carry = body.querySelector('#carry').checked;
          if (planId && await attempt(() => post('/users/bulk', { ids: [id], action: 'set_plan', plan_id: planId, carry_over: carry })) !== undefined) done('Тариф применён');
        } }, 'Применить сейчас'),
        h('button', { onclick: async () => {
          const planId = num(body.querySelector('#set-plan').value);
          const carry = body.querySelector('#carry').checked;
          if (planId && await attempt(() => post(`/users/${id}/plans`, { plan_id: planId, carry_over: carry }))) done('Добавлен в очередь');
        } }, 'В очередь')),
      queue && queue.length ? table([
        ['№', (q) => q.position],
        ['Тариф', (q) => (plans.find((p) => p.id === q.plan_id) || { name: q.plan_id }).name],
        ['Остаток', (q) => (q.carry_over ? 'переносится' : '—')],
        ['', (q) => h('button.danger', { onclick: async () => { if (await attempt(() => del(`/users/${id}/plans/${q.id}`)) !== undefined) done('Убран из очереди'); } }, 'Убрать')],
      ], queue) : h('div.muted', 'Очередь тарифов пуста'),

      h('h2', 'Устройства'),
      devices && devices.length ? table([
        ['Устройство', (d) => [d.model, d.os, d.os_version].filter(Boolean).join(' · ') || '—'],
        ['Приложение', (d) => d.app_version ?? d.user_agent ?? '—'],
        ['IP', (d) => d.ip ?? '—'],
        ['Последний раз', (d) => date(d.last_seen)],
        ['', (d) => h('button.danger', { onclick: async () => { if (await attempt(() => del(`/users/${id}/devices/${d.id}`)) !== undefined) done('Устройство убрано'); } }, 'Убрать')],
      ], devices) : h('div.muted', 'Устройств нет'),

      h('h2', 'Трафик за 30 дней'),
      usage && usage.length ? chart(usage.map((d) => [d.date, d.up + d.down])) : h('div.muted', 'Пока нет данных'),

      h('h2', 'Изменить'),
      editForm(u, plans, async (b) => { if (await attempt(() => patch(`/users/${id}`, b))) done('Сохранено'); }),
    );
  }
  draw();
}

export async function render(root) {
  let offset = 0;
  const selected = new Set();
  const plans = (await attempt(() => get('/plans'))) || [];
  const search = h('input', { placeholder: 'имя', type: 'search' });
  const statusSel = h('select', STATUSES.map(([v, t]) => h('option', { value: v }, t)));
  const sortSel = h('select', SORTS.map(([v, t]) => h('option', { value: v }, t)));
  const list = h('div');
  const pager = h('div.pager');
  const bulkBar = h('div.row');

  root.append(
    h('div.row', h('h1.grow', 'Пользователи'),
      h('button', { onclick: () => {
        const form = h('form.form',
          field('Префикс имени', 'prefix', { required: true }), field('Начать с номера', 'start', { type: 'number', value: 1 }),
          field('Сколько', 'count', { type: 'number', value: 10 }),
          field('Тариф', 'plan_id', { options: [['', '—'], ...plans.map((p) => [p.id, p.name])] }),
          h('div.row.end.wide', h('button.primary', { type: 'submit' }, 'Создать')));
        const close = modal('Создать пачкой', form);
        form.addEventListener('submit', async (e) => {
          e.preventDefault();
          const v = values(form);
          const r = await attempt(() => post('/users/bulk-create', { prefix: v.prefix, start: num(v.start), count: num(v.count), plan_id: num(v.plan_id) }));
          if (r) { close(); toast(`Создано: ${r.length}`); load(); }
        });
      } }, 'Пачкой'),
      h('button.primary', { onclick: () => {
        const close = modal('Новый пользователь', createForm(plans, async (b) => {
          const u = await attempt(() => post('/users', b));
          if (u) { close(); toast('Создан'); load(); openUser(u.id, plans, load); }
        }));
      } }, 'Новый')),
    h('div.card',
      h('div.row', search, statusSel, sortSel, h('button', { onclick: () => { offset = 0; load(); } }, 'Найти')),
      bulkBar, list, pager));
  search.addEventListener('keydown', (e) => { if (e.key === 'Enter') { offset = 0; load(); } });
  statusSel.addEventListener('change', () => { offset = 0; load(); });
  sortSel.addEventListener('change', () => { offset = 0; load(); });

  async function bulk(action, extra = {}) {
    const ids = [...selected];
    if (!ids.length) return;
    const r = await attempt(() => post('/users/bulk', { ids, action, ...extra }));
    if (r) { toast(`Готово: ${r.done.length}${r.failed.length ? `, ошибок ${r.failed.length}` : ''}`); selected.clear(); load(); }
  }

  function drawBulk() {
    clear(bulkBar);
    if (!selected.size) return;
    bulkBar.append(h('span.muted', `Выбрано: ${selected.size}`),
      h('button', { onclick: () => bulk('disable') }, 'Отключить'),
      h('button', { onclick: () => bulk('enable') }, 'Включить'),
      h('button', { onclick: () => bulk('reset_traffic') }, 'Сбросить трафик'),
      h('button', { onclick: () => { const d = num(window.prompt('Дней добавить?', '30')); if (d) bulk('add_days', { days: d }); } }, 'Продлить'),
      h('button.danger', { onclick: () => { if (confirmDo(`Удалить ${selected.size}?`)) bulk('delete'); } }, 'Удалить'));
  }

  async function load() {
    const q = new URLSearchParams({ offset, limit: PAGE, sort: sortSel.value });
    if (search.value.trim()) q.set('search', search.value.trim());
    if (statusSel.value) q.set('status', statusSel.value);
    const page = await attempt(() => get(`/users?${q}`));
    if (!page) return;
    drawBulk();
    clear(list).append(page.items.length === 0 ? h('div.muted', 'Никого не нашлось') : table([
      ['', (u) => h('input', { type: 'checkbox', checked: selected.has(u.id), onclick: (e) => {
        e.stopPropagation();
        if (e.target.checked) selected.add(u.id); else selected.delete(u.id);
        drawBulk();
      } })],
      ['Имя', (u) => u.username],
      ['Статус', (u) => status(u.status)],
      ['Трафик', (u) => h('div', `${bytes(u.used_traffic)} / ${bytes(u.data_limit)}`, usageBar(u.used_traffic, u.data_limit))],
      ['Срок', (u) => (u.expire_at ? day(u.expire_at) : '∞')],
      ['Онлайн', (u) => date(u.online_at)],
    ], page.items, (u) => openUser(u.id, plans, load)));
    clear(pager).append(
      h('span.muted', page.total ? `${offset + 1}–${offset + page.items.length} из ${page.total}` : ''),
      h('button', { disabled: offset === 0, onclick: () => { offset = Math.max(0, offset - PAGE); load(); } }, '←'),
      h('button', { disabled: offset + PAGE >= page.total, onclick: () => { offset += PAGE; load(); } }, '→'));
  }
  load();
}
