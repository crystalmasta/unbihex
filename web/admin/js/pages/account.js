// My account: password, two-factor login and sessions.

import { get, post, del } from '../api.js';
import { h, clear, attempt, toast, table, field, values, date } from '../ui.js';

export async function render(root, { me }) {
  const pass = h('form.form',
    field('Текущий пароль', 'current', { type: 'password', required: true }),
    field('Новый пароль', 'new', { type: 'password', required: true }),
    h('div.row.end.wide', h('button.primary', { type: 'submit' }, 'Сменить')));
  pass.addEventListener('submit', async (e) => {
    e.preventDefault();
    const v = values(pass);
    if (await attempt(() => post('/me/password', { current: v.current, new: v.new })) !== undefined) { pass.reset(); toast('Пароль сменён, другие сессии закрыты'); }
  });

  const totp = h('div');
  const sessions = h('div');
  root.append(h('h1', 'Мой аккаунт'), h('div.muted', `${me.username} · ${me.role}`),
    h('div.card', h('h2', 'Пароль'), pass),
    h('div.card', h('h2', 'Двухфакторный вход'), totp),
    h('div.card', h('h2', 'Сессии'), sessions));

  function drawTotp(enabled) {
    if (enabled) {
      const off = h('form.form',
        field('Пароль', 'password', { type: 'password', required: true }),
        field('Код', 'code', { required: true }),
        h('div.row.end.wide', h('button.danger', { type: 'submit' }, 'Отключить 2FA')));
      off.addEventListener('submit', async (e) => {
        e.preventDefault();
        const v = values(off);
        if (await attempt(() => post('/auth/totp/disable', v)) !== undefined) { toast('2FA отключена'); drawTotp(false); }
      });
      clear(totp).append(h('div.muted', 'Включена'), off);
      return;
    }
    clear(totp).append(h('button', { onclick: async () => {
      const s = await attempt(() => post('/auth/totp/setup'));
      if (!s) return;
      const confirm = h('form.form',
        field('Код из приложения', 'code', { required: true }),
        h('div.row.end.wide', h('button.primary', { type: 'submit' }, 'Подтвердить')));
      confirm.addEventListener('submit', async (e) => {
        e.preventDefault();
        if (await attempt(() => post('/auth/totp/enable', values(confirm))) !== undefined) { toast('2FA включена'); drawTotp(true); }
      });
      clear(totp).append(h('div.muted', 'Добавьте ключ в приложение-аутентификатор:'), h('div.mono', s.secret), h('div.mono', s.otpauth_url), confirm);
    } }, 'Включить 2FA'));
  }
  drawTotp(me.totp_enabled);

  async function loadSessions() {
    const list = await attempt(() => get('/auth/sessions'));
    if (!list) return;
    clear(sessions).append(table([
      ['Создана', (s) => date(s.created_at)],
      ['Последний раз', (s) => date(s.last_used_at)],
      ['IP', (s) => s.ip ?? ''],
      ['Устройство', (s) => s.user_agent ?? ''],
      ['', (s) => (s.current ? 'эта' : h('button.danger', { onclick: async () => { if (await attempt(() => del(`/auth/sessions/${s.id}`)) !== undefined) loadSessions(); } }, 'Закрыть'))],
    ], list));
  }
  loadSessions();
}
