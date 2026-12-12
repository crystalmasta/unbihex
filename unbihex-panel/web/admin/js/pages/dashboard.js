// The overview: counts, traffic of the last 30 days, and the nodes (owners).

import { get } from '../api.js';
import { h, attempt, chart, bytes, status, table } from '../ui.js';

export async function render(root, { me }) {
  const owner = me.role === 'owner';
  const [all, active, online, usage, nodes] = await Promise.all([
    attempt(() => get('/users?limit=1')),
    attempt(() => get('/users?status=active&limit=1')),
    owner ? attempt(() => get('/system/online')) : null,
    attempt(() => get('/usage?days=30')),
    owner ? attempt(() => get('/nodes')) : null,
  ]);
  const days = usage || [];
  const total = days.reduce((s, d) => s + d.up + d.down, 0);
  const stat = (v, k) => h('div.stat', h('div.v', v), h('div.k', k));

  root.append(
    h('h1', 'Обзор'),
    h('div.card', h('div.stats',
      stat(all ? all.total : '—', 'Пользователей'),
      stat(active ? active.total : '—', 'Активных'),
      owner && stat(online ? online.length : '—', 'Онлайн сейчас'),
      stat(bytes(total), 'Трафик за 30 дней'))),
    h('div.card', h('h2', 'Трафик по дням'), days.length ? chart(days.map((d) => [d.date, d.up + d.down])) : h('div.muted', 'Пока нет данных')),
    h('div', owner && nodes && nodes.length > 0 && h('div.card', h('h2', 'Узлы'), table([
      ['Узел', (n) => n.name],
      ['Адрес', (n) => n.address],
      ['Связь', (n) => (n.connected === true ? status('active') : n.connected === false ? status('disabled') : '—')],
      ['CPU', (n) => (n.info ? `${n.info.cpu_percent.toFixed(0)}%` : '—')],
    ], nodes))),
  );
}
