// The admin UI: login, the side menu and a page per hash route (#/users, #/plans, …).

import { get, login, logout, loggedIn, setLogoutHandler } from './api.js';
import { h, clear, attempt, toast } from './ui.js';

const PAGES = [
  ['dashboard', 'Обзор', () => import('./pages/dashboard.js'), false],
  ['users', 'Пользователи', () => import('./pages/users.js'), false],
  ['plans', 'Тарифы', () => import('./pages/plans.js'), false],
  ['inbounds', 'Inbound-ы и хосты', () => import('./pages/inbounds.js'), true],
  ['nodes', 'Узлы', () => import('./pages/nodes.js'), true],
  ['admins', 'Админы', () => import('./pages/admins.js'), true],
  ['notify', 'Уведомления', () => import('./pages/notify.js'), true],
  ['settings', 'Настройки', () => import('./pages/settings.js'), true],
  ['audit', 'Журнал', () => import('./pages/audit.js'), false],
  ['account', 'Мой аккаунт', () => import('./pages/account.js'), false],
];

const app = document.getElementById('app');
let me = null;

function loginView() {
  const err = h('div.muted');
  const totp = h('label', { hidden: true }, 'Код из приложения', h('input', { name: 'totp', inputmode: 'numeric', autocomplete: 'one-time-code' }));
  const form = h('form',
    h('h1', 'Unbihex Panel'),
    h('label', 'Логин', h('input', { name: 'username', autocomplete: 'username', required: true })),
    h('label', 'Пароль', h('input', { name: 'password', type: 'password', autocomplete: 'current-password', required: true })),
    totp, err,
    h('button.primary', { type: 'submit' }, 'Войти'));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = new FormData(form);
    try {
      me = await login(f.get('username'), f.get('password'), f.get('totp'));
      route();
    } catch (ex) {
      if (ex.code === 'totp_required') { totp.hidden = false; err.textContent = 'Введите код 2FA'; return; }
      err.textContent = ex.message;
    }
  });
  clear(app).append(h('div.center', h('div.card.login', form)));
}

function layout(active) {
  const main = h('main');
  const owner = me && me.role === 'owner';
  const nav = PAGES.filter(([, , , ownerOnly]) => owner || !ownerOnly)
    .map(([id, title]) => h(id === active ? 'a.active' : 'a', { href: `#/${id}` }, title));
  clear(app).append(h('div.layout',
    h('nav.side', h('div.brand', 'Unbihex'), nav,
      h('div.who', me ? `${me.username} · ${me.role}` : ''),
      h('a', { href: '#', onclick: async (e) => { e.preventDefault(); await logout(); me = null; loginView(); } }, 'Выйти')),
    main));
  return main;
}

async function route() {
  if (!loggedIn()) return loginView();
  if (!me) {
    me = await attempt(() => get('/me'));
    if (!me) return loginView();
  }
  const id = (location.hash.replace(/^#\//, '') || 'dashboard').split('/')[0];
  const page = PAGES.find(([p]) => p === id) || PAGES[0];
  const main = layout(page[0]);
  try {
    const mod = await page[2]();
    await mod.render(main, { me });
  } catch (e) {
    main.append(h('div.card', 'Ошибка: ', e.message || String(e)));
  }
}

setLogoutHandler(() => { me = null; toast('Сессия закончилась', true); loginView(); });
window.addEventListener('hashchange', route);
route();
