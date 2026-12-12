import { get, post, put, del } from '../api.js';
import { h, clear, attempt, toast, modal, confirmDo, table, field, values, num } from '../ui.js';

const SECURITY_TYPES = [['reality', 'REALITY'], ['tls', 'TLS'], ['shadowsocks', 'Shadowsocks 2022 (без TLS)']];

function inboundForm(i, onSave) {
  const sec = i.security || { type: 'reality', server_names: [] };
  const form = h('form.form',
    field('Тег', 'tag', { value: i.tag, required: true }),
    field('Протокол', 'protocol', { options: [['vless', 'VLESS'], ['trojan', 'Trojan'], ['shadowsocks', 'Shadowsocks 2022'], ['vmess', 'VMess']], value: i.protocol || 'vless' }),
    field('Адрес', 'listen', { value: i.listen || '0.0.0.0' }),
    field('Порт', 'port', { type: 'number', value: i.port ?? 443, required: true }),
    field('Тип', 'type', { options: SECURITY_TYPES, value: sec.type }),
    field('REALITY dest (host:port)', 'dest', { value: sec.dest ?? '' }),
    field('Имена серверов через запятую', 'server_names', { value: (sec.server_names || []).join(', ') }),
    field('Приватный ключ (пусто — создать)', 'private_key', { value: '' }),
    field('TLS сертификат (путь)', 'certificate_file', { value: sec.certificate_file ?? '' }),
    field('TLS ключ (путь)', 'key_file', { value: sec.key_file ?? '' }),
    field('Ключ сервера Shadowsocks (пусто — создать)', 'server_key', { value: sec.server_key ?? '' }),
    h('div.muted.wide', 'Для Shadowsocks 2022 выберите и протокол, и защиту «Shadowsocks 2022».'),
    field('Включён', 'enabled', { type: 'checkbox', value: i.enabled ?? true }),
    h('div.row.end.wide', h('button.primary', { type: 'submit' }, 'Сохранить')),
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const v = values(form);
    onSave({
      tag: v.tag,
      protocol: v.protocol,
      listen: v.listen,
      port: num(v.port),
      enabled: v.enabled,
      security: v.type === 'reality'
        ? { type: 'reality', dest: v.dest, server_names: v.server_names.split(',').map((s) => s.trim()).filter(Boolean), private_key: v.private_key, short_ids: sec.short_ids || [] }
        : v.type === 'shadowsocks'
          ? { type: 'shadowsocks', server_key: v.server_key.trim() }
          : { type: 'tls', certificate_file: v.certificate_file, key_file: v.key_file },
    });
  });
  return form;
}

function hostForm(x, inbounds, onSave) {
  const form = h('form.form',
    field('Inbound', 'inbound_id', { options: inbounds.map((i) => [i.id, i.tag]), value: x.inbound_id ?? '' }),
    field('Название (можно {USERNAME}, {DATA_LEFT}, {DAYS_LEFT})', 'remark', { value: x.remark ?? '', required: true }),
    field('Адрес', 'address', { value: x.address ?? '', required: true }),
    field('Порт (пусто — как у inbound)', 'port', { type: 'number', value: x.port ?? '' }),
    field('SNI', 'sni', { value: x.sni ?? '' }),
    field('Отпечаток (chrome, firefox…)', 'fingerprint', { value: x.fingerprint ?? '' }),
    field('Включён', 'enabled', { type: 'checkbox', value: x.enabled ?? true }),
    h('div.row.end.wide', h('button.primary', { type: 'submit' }, 'Сохранить')),
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const v = values(form);
    onSave({ inbound_id: num(v.inbound_id), remark: v.remark, address: v.address, port: num(v.port), sni: v.sni || null, fingerprint: v.fingerprint || null, enabled: v.enabled });
  });
  return form;
}

export async function render(root, { me }) {
  const owner = me.role === 'owner';
  const list = h('div');
  root.append(h('div.row', h('h1.grow', 'Inbound-ы'),
    owner && h('button.primary', { onclick: () => {
      const close = modal('Новый inbound', inboundForm({}, async (body) => {
        if (await attempt(() => post('/inbounds', body))) { close(); toast('Inbound создан'); load(); }
      }));
    } }, 'Новый inbound')), h('div.card', list));

  async function load() {
    const inbounds = await attempt(() => get('/inbounds'));
    if (!inbounds) return;
    clear(list).append(inbounds.length === 0 ? h('div.muted', 'Inbounds пока нет') : table([
      ['Тег', (i) => i.tag],
      ['Протокол', (i) => i.protocol],
      ['Порт', (i) => `${i.listen}:${i.port}`],
      ['Защита', (i) => i.security.type],
      ['Публичный ключ', (i) => i.security.type === 'reality' ? h('span.mono', i.security.public_key) : '—'],
      ['Вкл', (i) => i.enabled ? 'да' : 'нет'],
      ['', (i) => owner && h('button.danger', { onclick: async (e) => {
        e.stopPropagation();
        if (confirmDo(`Удалить inbound ${i.tag}?`) && await attempt(() => del(`/inbounds/${i.id}`)) !== undefined) { toast('Удалён'); load(); }
      } }, 'Удалить')],
    ], inbounds, owner ? (i) => {
      const close = modal(`Inbound ${i.tag}`, inboundForm(i, async (body) => {
        if (await attempt(() => put(`/inbounds/${i.id}`, body))) { close(); toast('Сохранено'); load(); }
      }));
    } : null));
  }
  const hosts = h('div');
  root.append(h('div.row', h('h1.grow', 'Хосты'),
    h('button.primary', { onclick: async () => {
      const inbounds = (await attempt(() => get('/inbounds'))) || [];
      if (!inbounds.length) { toast('Сначала создайте inbound', true); return; }
      const close = modal('Новый хост', hostForm({}, inbounds, async (body) => {
        if (await attempt(() => post('/hosts', body))) { close(); toast('Хост создан'); loadHosts(); }
      }));
    } }, 'Новый хост')), h('div.card', hosts));

  async function loadHosts() {
    const [list, inbounds] = await Promise.all([attempt(() => get('/hosts')), attempt(() => get('/inbounds'))]);
    if (!list || !inbounds) return;
    const tag = (id) => (inbounds.find((i) => i.id === id) || { tag: id }).tag;
    clear(hosts).append(list.length === 0 ? h('div.muted', 'Хостов пока нет: без них подписка пустая') : table([
      ['Название', (x) => x.remark],
      ['Адрес', (x) => `${x.address}:${x.port ?? 'порт inbound'}`],
      ['Inbound', (x) => tag(x.inbound_id)],
      ['SNI', (x) => x.sni ?? '—'],
      ['Вкл', (x) => (x.enabled ? 'да' : 'нет')],
      ['', (x) => h('button.danger', { onclick: async (e) => {
        e.stopPropagation();
        if (confirmDo(`Удалить хост ${x.remark}?`) && await attempt(() => del(`/hosts/${x.id}`)) !== undefined) { toast('Удалён'); loadHosts(); }
      } }, 'Удалить')],
    ], list, (x) => {
      const close = modal(`Хост ${x.remark}`, hostForm(x, inbounds, async (body) => {
        if (await attempt(() => put(`/hosts/${x.id}`, body))) { close(); toast('Сохранено'); loadHosts(); }
      }));
    }));
  }
  load();
  loadHosts();
}
