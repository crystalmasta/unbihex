// Admins (owners): owners and resellers, their quotas, Telegram and allowed plans.

import { get, post, put, patch, del } from '../api.js';
import { h, clear, attempt, toast, modal, confirmDo, table, field, values, num, bytes, gbToBytes, bytesToGb, status } from '../ui.js';

const ROLES = [['admin', 'реселлер'], ['owner', 'владелец']];

function adminForm(a, onSave) {
  const editing = a.id !== undefined;
  const form = h('form.form',
    !editing && field('Логин', 'username', { required: true }),
    field(editing ? 'Новый пароль (пусто — оставить)' : 'Пароль', 'password', { type: 'password', required: !editing }),
    field('Роль', 'role', { options: ROLES, value: a.role || 'admin' }),
    field('Лимит пользователей (пусто — без лимита)', 'max_users', { type: 'number', value: a.max_users ?? '' }),
    field('Лимит трафика, ГБ', 'max_traffic', { type: 'number', step: 'any', value: bytesToGb(a.max_traffic) }),
    field('Telegram ID', 'telegram_id', { type: 'number', value: a.telegram_id ?? '' }),
    editing && field('Отключён', 'disabled', { type: 'checkbox', value: a.disabled }),
    h('div.row.end.wide', h('button.primary', { type: 'submit' }, 'Сохранить')));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const v = values(form);
    const body = { role: v.role, max_users: num(v.max_users), max_traffic: gbToBytes(v.max_traffic), telegram_id: num(v.telegram_id) };
    if (!editing) Object.assign(body, { username: v.username.trim(), password: v.password });
    else { body.disabled = v.disabled; if (v.password) body.password = v.password; }
    onSave(body);
  });
  return form;
}

async function plansBlock(a) {
  const [plans, allowed] = await Promise.all([attempt(() => get('/plans')), attempt(() => get(`/admins/${a.id}/plans`))]);
  if (!plans || !allowed) return h('div');
  const form = h('form.form',
    plans.length === 0 ? h('div.muted.wide', 'Тарифов нет') : plans.map((p) => field(p.name, `plan_${p.id}`, { type: 'checkbox', value: allowed.plan_ids.includes(p.id) })),
    h('div.row.end.wide', h('button', { type: 'submit' }, 'Сохранить тарифы')));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const v = values(form);
    const ids = plans.filter((p) => v[`plan_${p.id}`]).map((p) => p.id);
    if (await attempt(() => put(`/admins/${a.id}/plans`, { plan_ids: ids }))) toast('Тарифы сохранены');
  });
  return h('div', h('h2', 'Разрешённые тарифы'), h('div.muted', 'Реселлер выдаёт только эти тарифы; пусто — любые.'), form);
}

export async function render(root) {
  const list = h('div');
  root.append(h('div.row', h('h1.grow', 'Админы'),
    h('button.primary', { onclick: () => {
      const close = modal('Новый админ', adminForm({}, async (body) => {
        if (await attempt(() => post('/admins', body))) { close(); toast('Создан'); load(); }
      }));
    } }, 'Новый админ')), h('div.card', list));

  async function load() {
    const page = await attempt(() => get('/admins?limit=100'));
    if (!page) return;
    clear(list).append(table([
      ['Логин', (a) => a.username],
      ['Роль', (a) => (a.role === 'owner' ? 'владелец' : 'реселлер')],
      ['Статус', (a) => status(a.disabled ? 'disabled' : 'active')],
      ['2FA', (a) => (a.totp_enabled ? 'да' : 'нет')],
      ['Лимит пользователей', (a) => a.max_users ?? '∞'],
      ['Лимит трафика', (a) => bytes(a.max_traffic)],
      ['Telegram', (a) => a.telegram_id ?? '—'],
      ['', (a) => h('button.danger', { onclick: async (e) => {
        e.stopPropagation();
        if (confirmDo(`Удалить админа ${a.username}? Его пользователи останутся без владельца.`) && await attempt(() => del(`/admins/${a.id}`)) !== undefined) { toast('Удалён'); load(); }
      } }, 'Удалить')],
    ], page.items, async (a) => {
      const body = h('div', adminForm(a, async (b) => {
        if (await attempt(() => patch(`/admins/${a.id}`, b))) { close(); toast('Сохранено'); load(); }
      }));
      const close = modal(`Админ ${a.username}`, body);
      if (a.role !== 'owner') body.append(await plansBlock(a));
    }));
  }
  load();
}
