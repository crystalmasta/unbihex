// Plans: list, create, edit, delete (owners change them; resellers only see theirs).

import { get, post, patch, del } from '../api.js';
import { h, clear, attempt, toast, modal, confirmDo, table, field, values, num, bytes, gbToBytes, bytesToGb } from '../ui.js';

const RESETS = [['no_reset', 'без сброса'], ['day', 'день'], ['week', 'неделя'], ['month', 'месяц'], ['year', 'год']];

function planForm(p, onSave) {
  const form = h('form.form',
    field('Название', 'name', { value: p.name, required: true }),
    field('Трафик, ГБ (пусто — без лимита)', 'data_limit', { type: 'number', step: 'any', value: bytesToGb(p.data_limit) }),
    field('Срок, дней (пусто — бессрочно)', 'duration_days', { type: 'number', value: p.duration_days ?? '' }),
    field('Сброс трафика', 'reset_strategy', { options: RESETS, value: p.reset_strategy || 'no_reset' }),
    field('Устройств', 'device_limit', { type: 'number', value: p.device_limit ?? '' }),
    field('IP одновременно', 'ip_limit', { type: 'number', value: p.ip_limit ?? '' }),
    field('Заметка', 'note', { type: 'textarea', value: p.note ?? '', wide: true }),
    h('div.row.end.wide', h('button.primary', { type: 'submit' }, 'Сохранить')));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const v = values(form);
    onSave({
      name: v.name,
      data_limit: gbToBytes(v.data_limit),
      duration_days: num(v.duration_days),
      reset_strategy: v.reset_strategy,
      device_limit: num(v.device_limit),
      ip_limit: num(v.ip_limit),
      note: v.note || null,
    });
  });
  return form;
}

export async function render(root, { me }) {
  const owner = me.role === 'owner';
  const list = h('div');
  root.append(h('div.row', h('h1.grow', 'Тарифы'),
    owner && h('button.primary', { onclick: () => {
      const close = modal('Новый тариф', planForm({}, async (body) => {
        if (await attempt(() => post('/plans', body))) { close(); toast('Тариф создан'); load(); }
      }));
    } }, 'Новый тариф')), h('div.card', list));

  async function load() {
    const plans = await attempt(() => get('/plans'));
    if (!plans) return;
    clear(list).append(plans.length === 0 ? h('div.muted', 'Тарифов пока нет') : table([
      ['Название', (p) => p.name],
      ['Трафик', (p) => bytes(p.data_limit)],
      ['Срок', (p) => (p.duration_days ? `${p.duration_days} дн.` : '∞')],
      ['Сброс', (p) => (RESETS.find(([k]) => k === p.reset_strategy) || [, p.reset_strategy])[1]],
      ['Устройств', (p) => p.device_limit ?? '∞'],
      ['', (p) => owner && h('button.danger', { onclick: async (e) => {
        e.stopPropagation();
        if (confirmDo(`Удалить тариф ${p.name}?`) && await attempt(() => del(`/plans/${p.id}`)) !== undefined) { toast('Удалён'); load(); }
      } }, 'Удалить')],
    ], plans, owner ? (p) => {
      const close = modal(`Тариф ${p.name}`, planForm(p, async (body) => {
        if (await attempt(() => patch(`/plans/${p.id}`, body))) { close(); toast('Сохранено'); load(); }
      }));
    } : null));
  }
  load();
}
