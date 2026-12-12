// Nodes (owners): the panel's certificate for new nodes, the list with health, add and edit.

import { get, post, put, del } from '../api.js';
import { h, clear, attempt, toast, modal, confirmDo, table, field, values, num, bytes, status, copy } from '../ui.js';

function nodeForm(n, inbounds, onSave) {
  const ids = n.inbound_ids || [];
  const form = h('form.form',
    field('Название', 'name', { value: n.name ?? '', required: true }),
    field('Адрес (домен или IP)', 'address', { value: n.address ?? '', required: true }),
    field('Порт API', 'api_port', { type: 'number', value: n.api_port ?? 62050 }),
    field('Коэффициент трафика', 'coef', { type: 'number', step: 'any', value: (n.usage_permille ?? 1000) / 1000 }),
    field('SHA-256 сертификата узла', 'cert_sha256', { value: n.cert_sha256 ?? '', required: true, wide: true }),
    field('Включён', 'enabled', { type: 'checkbox', value: n.enabled ?? true }),
    h('div.wide.muted', 'Inbound-ы узла:'),
    inbounds.map((i) => field(i.tag, `inbound_${i.id}`, { type: 'checkbox', value: ids.includes(i.id) })),
    h('div.row.end.wide', h('button.primary', { type: 'submit' }, 'Сохранить')));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const v = values(form);
    onSave({
      name: v.name,
      address: v.address,
      api_port: num(v.api_port),
      cert_sha256: v.cert_sha256.trim(),
      usage_permille: Math.round(Number(v.coef || 1) * 1000),
      enabled: v.enabled,
      inbound_ids: inbounds.filter((i) => v[`inbound_${i.id}`]).map((i) => i.id),
    });
  });
  return form;
}

export async function render(root) {
  const cert = h('div');
  const list = h('div');
  root.append(
    h('div.row', h('h1.grow', 'Узлы'), h('button.primary', { onclick: async () => {
      const inbounds = (await attempt(() => get('/inbounds'))) || [];
      const close = modal('Новый узел', nodeForm({}, inbounds, async (body) => {
        if (await attempt(() => post('/nodes', body))) { close(); toast('Узел добавлен: связь появится в течение 15 секунд'); load(); }
      }));
    } }, 'Новый узел')),
    h('div.card', cert),
    h('div.card', list));

  const pc = await attempt(() => get('/nodes/panel-cert'));
  if (pc) {
    cert.append(h('div.muted', 'Запустите на сервере unbihex-node с NODE_PANEL_CERT_SHA256 = отпечатку панели:'),
      h('div.row', h('span.mono.grow', pc.sha256), h('button', { onclick: () => copy(pc.sha256) }, 'Копировать')));
  }

  async function load() {
    const [nodes, inbounds] = await Promise.all([attempt(() => get('/nodes')), attempt(() => get('/inbounds'))]);
    if (!nodes || !inbounds) return;
    clear(list).append(nodes.length === 0 ? h('div.muted', 'Узлов пока нет: ядро работает только в панели') : table([
      ['Узел', (n) => n.name],
      ['Адрес', (n) => `${n.address}:${n.api_port}`],
      ['Связь', (n) => (n.connected === true ? status('active') : n.connected === false ? status('disabled') : '—')],
      ['Ошибка', (n) => n.error ?? ''],
      ['Версия', (n) => (n.info ? n.info.version : '—')],
      ['CPU', (n) => (n.info ? `${n.info.cpu_percent.toFixed(0)}%` : '—')],
      ['Память', (n) => (n.info ? `${bytes(n.info.mem_used)} / ${bytes(n.info.mem_total)}` : '—')],
      ['Коэф.', (n) => n.usage_permille / 1000],
      ['', (n) => h('button.danger', { onclick: async (e) => {
        e.stopPropagation();
        if (confirmDo(`Удалить узел ${n.name}? Он остановит inbound-ы и забудет пользователей.`) && await attempt(() => del(`/nodes/${n.id}`)) !== undefined) { toast('Удалён'); load(); }
      } }, 'Удалить')],
    ], nodes, (n) => {
      const close = modal(`Узел ${n.name}`, nodeForm(n, inbounds, async (body) => {
        if (await attempt(() => put(`/nodes/${n.id}`, body))) { close(); toast('Сохранено'); load(); }
      }));
    }));
  }
  load();
}
