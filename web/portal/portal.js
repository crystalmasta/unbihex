// The client portal: log in with the subscription link or Telegram, then see the subscription,
// its links, devices and traffic. The portal token lives in localStorage (a portal session
// lasts days, the link itself is the stronger secret anyway).

const KEY = 'unbihex.portal';
const app = document.getElementById('app');

function h(spec, attrs, ...children) {
  const [tag, ...rest] = spec.split(/(?=[.#])/);
  const el = document.createElement(tag || 'div');
  for (const r of rest) { if (r[0] === '.') el.classList.add(r.slice(1)); else el.id = r.slice(1); }
  if (attrs !== null && attrs !== undefined && (typeof attrs !== 'object' || attrs instanceof Node || Array.isArray(attrs))) { children.unshift(attrs); attrs = null; }
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'style') Object.assign(el.style, v);
    else if (k === 'value') el.value = v;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

function svgImage(svg) {
  const bytes = new TextEncoder().encode(svg);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return h('img', { src: `data:image/svg+xml;base64,${btoa(bin)}`, width: 220, height: 220, alt: 'QR-код ссылки' });
}

function bytes(n) {
  if (n === null || n === undefined) return '∞';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0; let v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${u[i]}`;
}

function toast(text, bad = false) {
  document.querySelectorAll('.toast').forEach((t) => t.remove());
  const t = h(`div.toast${bad ? '.bad' : ''}`, text);
  document.body.append(t);
  setTimeout(() => t.remove(), bad ? 6000 : 2500);
}

async function call(method, path, body) {
  const headers = {};
  const token = localStorage.getItem(KEY);
  if (token) headers.authorization = `Bearer ${token}`;
  if (body !== undefined) headers['content-type'] = 'application/json';
  const resp = await fetch(`/portal/api${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await resp.text();
  const data = text ? JSON.parse(text) : null;
  if (resp.status === 401 && token) { localStorage.removeItem(KEY); start(); throw new Error('Сессия закончилась'); }
  if (!resp.ok) throw new Error((data && data.message) || `HTTP ${resp.status}`);
  return data;
}

const STATUS = { active: 'активна', on_hold: 'ждёт первого подключения', limited: 'трафик закончился', expired: 'срок истёк', disabled: 'отключена' };

function loginView(info) {
  const err = h('div.muted');
  const form = h('form',
    h('h1', info.title || 'Подписка'),
    info.link_login && [
      h('label', 'Ссылка подписки', h('input', { name: 'link', placeholder: 'https://…/sub/…', required: true, autocomplete: 'off' })),
      h('button.primary', { type: 'submit' }, 'Войти'),
    ],
    err);
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const r = await call('POST', '/login', { link: new FormData(form).get('link') });
      localStorage.setItem(KEY, r.token);
      start();
    } catch (ex) { err.textContent = ex.message; }
  });
  const card = h('div.card.login', form);
  if (info.password_login) {
    const perr = h('div.muted');
    const pform = h('form',
      info.link_login && h('div.muted', 'или по имени и паролю'),
      h('label', 'Имя', h('input', { name: 'username', autocomplete: 'username', required: true })),
      h('label', 'Пароль', h('input', { name: 'password', type: 'password', autocomplete: 'current-password', required: true })),
      h('button.primary', { type: 'submit' }, 'Войти'), perr);
    pform.addEventListener('submit', async (e) => {
      e.preventDefault();
      const f = new FormData(pform);
      try {
        const r = await call('POST', '/login/password', { username: f.get('username'), password: f.get('password') });
        localStorage.setItem(KEY, r.token);
        start();
      } catch (ex) { perr.textContent = ex.message; }
    });
    card.append(pform);
  }
  if (info.telegram_login && info.telegram_bot) {
    // Redirect mode: Telegram comes back to this page with the signed fields in the query.
    const s = document.createElement('script');
    s.async = true;
    s.src = 'https://telegram.org/js/telegram-widget.js?22';
    s.setAttribute('data-telegram-login', info.telegram_bot);
    s.setAttribute('data-size', 'large');
    s.setAttribute('data-auth-url', `${location.origin}/portal/`);
    card.append(h('div.muted', 'или'), s);
  }
  if (!info.link_login && !info.telegram_login && !info.password_login) card.append(h('div.muted', 'Вход в портал выключен.'));
  if (info.support_url) card.append(h('div', h('a', { href: info.support_url, target: '_blank', rel: 'noopener' }, 'Поддержка')));
  app.replaceChildren(h('div.center', card));
}

async function dashboard(info) {
  const [me, links, devices, usage] = await Promise.all([call('GET', '/me'), call('GET', '/subscription'), call('GET', '/devices'), call('GET', '/usage?days=30')]);
  const qr = links.links.length ? await call('GET', '/subscription/qr').catch(() => null) : null;
  const used = me.data_limit ? Math.min(100, (me.used_traffic / me.data_limit) * 100) : 0;
  const total = usage.reduce((s, d) => s + d.up + d.down, 0);
  const max = Math.max(1, ...usage.map((d) => d.up + d.down));

  const main = h('main',
    h('div.row', h('h1.grow', info.title || 'Подписка'),
      h('button', { onclick: async () => { try { await call('POST', '/logout'); } catch { /* gone */ } localStorage.removeItem(KEY); start(); } }, 'Выйти')),
    info.announcements.map((a) => h('div.card', a)),
    h('div.card',
      h('div.row', h('h2.grow', me.username), h(`span.chip.s-${me.status}`, STATUS[me.status] || me.status)),
      h('div.stats',
        h('div.stat', h('div.v', `${bytes(me.used_traffic)} / ${bytes(me.data_limit)}`), h('div.k', 'Трафик'), h('div.bar', h('i', { style: { width: `${used}%` } }))),
        h('div.stat', h('div.v', me.expire_at ? new Date(me.expire_at * 1000).toLocaleDateString() : (me.status === 'on_hold' ? 'после подключения' : 'бессрочно')), h('div.k', 'Действует до')),
        h('div.stat', h('div.v', `${devices.length}${me.device_limit ? ` / ${me.device_limit}` : ''}`), h('div.k', 'Устройств')))),
    h('div.card', h('h2', 'Ссылка для приложения'),
      qr && svgImage(qr.svg),
      links.links.map((l) => h('div.row', h('span.mono.grow', l),
        h('button', { onclick: () => navigator.clipboard.writeText(l).then(() => toast('Скопировано')) }, 'Копировать'))),
      h('div.row', h('button', { onclick: async () => {
        if (!window.confirm('Старая ссылка перестанет работать на всех устройствах. Продолжить?')) return;
        try { await call('POST', '/subscription/reissue'); toast('Новая ссылка готова'); start(); } catch (ex) { toast(ex.message, true); }
      } }, 'Получить новую ссылку'))),
    info.password_login && h('div.card', h('h2', 'Пароль для входа'),
      h('div.row',
        h('input', { id: 'newpass', type: 'password', placeholder: 'новый пароль, от 8 символов', autocomplete: 'new-password' }),
        h('button', { onclick: async () => {
          const v = document.getElementById('newpass').value;
          try { await call('POST', '/password', { password: v }); toast('Пароль сохранён'); } catch (ex) { toast(ex.message, true); }
        } }, 'Сохранить'),
        h('button.danger', { onclick: async () => {
          try { await call('POST', '/password', { password: null }); toast('Пароль убран'); } catch (ex) { toast(ex.message, true); }
        } }, 'Убрать'))),
    h('div.card', h('h2', 'Устройства'),
      devices.length === 0 ? h('div.muted', 'Пока ни одного') : devices.map((d) => h('div.row',
        h('span.grow', [d.model, d.os, d.os_version].filter(Boolean).join(' · ') || d.user_agent || 'устройство',
          h('span.muted', ` · ${new Date(d.last_seen * 1000).toLocaleString()}`)),
        h('button.danger', { onclick: async () => {
          if (!window.confirm('Убрать устройство? Место под лимитом освободится.')) return;
          try { await call('DELETE', `/devices/${d.id}`); start(); } catch (ex) { toast(ex.message, true); }
        } }, 'Убрать')))),
    h('div.card', h('h2', `Трафик за 30 дней: ${bytes(total)}`),
      usage.length === 0 ? h('div.muted', 'Пока нет данных')
        : h('div.chart', usage.map((d) => h('i', { title: `${d.date}: ${bytes(d.up + d.down)}`, style: { height: `${Math.max(1, ((d.up + d.down) / max) * 100)}%` } })))),
    info.support_url && h('div', h('a', { href: info.support_url, target: '_blank', rel: 'noopener' }, 'Поддержка')));
  app.replaceChildren(main);
}

async function telegramReturn() {
  const q = new URLSearchParams(location.search);
  if (!q.has('hash') || !q.has('id')) return;
  history.replaceState(null, '', location.pathname);
  try {
    const r = await call('POST', '/login/telegram', Object.fromEntries(q.entries()));
    localStorage.setItem(KEY, r.token);
  } catch (ex) { toast(ex.message, true); }
}

async function start() {
  try {
    await telegramReturn();
    const info = await call('GET', '/info');
    document.title = info.title || 'Подписка';
    if (!localStorage.getItem(KEY)) return loginView(info);
    await dashboard(info);
  } catch (ex) {
    app.replaceChildren(h('div.center', h('div.card', ex.message)));
  }
}

start();
