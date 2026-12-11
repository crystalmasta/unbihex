// The audit log: who did what, filtered by action (exact, or a prefix like user.*).

import { get } from '../api.js';
import { h, clear, attempt, table, date } from '../ui.js';

const PAGE = 50;

export async function render(root) {
  let offset = 0;
  const filter = h('input', { placeholder: 'действие или user.*', type: 'search' });
  const list = h('div');
  const pager = h('div.pager');
  root.append(h('h1', 'Журнал'),
    h('div.card', h('div.row', filter, h('button', { onclick: () => { offset = 0; load(); } }, 'Найти')), list, pager));
  filter.addEventListener('keydown', (e) => { if (e.key === 'Enter') { offset = 0; load(); } });

  async function load() {
    const q = new URLSearchParams({ offset, limit: PAGE });
    if (filter.value.trim()) q.set('action', filter.value.trim());
    const page = await attempt(() => get(`/audit?${q}`));
    if (!page) return;
    clear(list).append(page.items.length === 0 ? h('div.muted', 'Записей нет') : table([
      ['Когда', (a) => date(a.at)],
      ['Кто', (a) => a.admin_username ?? 'система'],
      ['Действие', (a) => a.action],
      ['Цель', (a) => a.target ?? ''],
      ['Подробности', (a) => (a.details ? h('span.mono', JSON.stringify(a.details)) : '')],
      ['IP', (a) => a.ip ?? ''],
    ], page.items));
    clear(pager).append(
      h('span.muted', page.total ? `${offset + 1}–${offset + page.items.length} из ${page.total}` : ''),
      h('button', { disabled: offset === 0, onclick: () => { offset = Math.max(0, offset - PAGE); load(); } }, '←'),
      h('button', { disabled: offset + PAGE >= page.total, onclick: () => { offset += PAGE; load(); } }, '→'));
  }
  load();
}
