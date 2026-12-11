// Panel settings (owners): subscriptions, the portal, reminders and notifications.

import { get, put } from '../api.js';
import { h, clear, attempt, toast, field, values, num } from '../ui.js';

const list = (s) => s.split(',').map((x) => x.trim()).filter(Boolean);
const lines = (s) => s.split('\n').map((x) => x.trim()).filter(Boolean);

export async function render(root) {
  const card = h('div.card');
  root.append(h('h1', 'Настройки'), card);

  function draw(s) {
    const form = h('form.form',
      h('h2.wide', 'Подписки'),
      field('Адрес подписок (https://sub.example.com)', 'subscription_url', { value: s.subscription_url }),
      field('Название профиля', 'profile_title', { value: s.profile_title }),
      field('Интервал обновления, часов', 'update_interval_hours', { type: 'number', value: s.update_interval_hours }),
      field('Поддержка (https:// или tg://)', 'support_url', { value: s.support_url ?? '' }),
      field('Страница профиля', 'web_page_url', { value: s.web_page_url ?? '' }),
      field('Объявления, по одному в строке', 'announcements', { type: 'textarea', value: s.announcements.join('\n'), wide: true }),
      h('h2.wide', 'Портал'),
      field('Вход по ссылке', 'portal_link_login', { type: 'checkbox', value: s.portal_link_login }),
      field('Вход через Telegram', 'portal_telegram_login', { type: 'checkbox', value: s.portal_telegram_login }),
      field('Вход по имени и паролю', 'portal_password_login', { type: 'checkbox', value: s.portal_password_login }),
      field('Имя бота для входа (без @)', 'telegram_bot_username', { value: s.telegram_bot_username ?? '' }),
      h('h2.wide', 'Напоминания и уведомления'),
      field('Напоминать о трафике, %, через запятую', 'remind_usage_percent', { value: s.remind_usage_percent.join(', ') }),
      field('Напоминать за дней до конца, через запятую', 'remind_days_left', { value: s.remind_days_left.join(', ') }),
      field('События для админов, через запятую', 'notify_admin_events', { value: s.notify_admin_events.join(', '), wide: true }),
      field('Уведомлять пользователей в Telegram', 'notify_users', { type: 'checkbox', value: s.notify_users }),
      field('Discord webhook', 'discord_webhook_url', { value: s.discord_webhook_url ?? '' }),
      field('Язык уведомлений', 'notify_language', { options: [['ru', 'Русский'], ['en', 'English']], value: s.notify_language }),
      h('div.row.end.wide', h('button.primary', { type: 'submit' }, 'Сохранить')));
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const v = values(form);
      const saved = await attempt(() => put('/settings', {
        subscription_url: v.subscription_url.trim(),
        profile_title: v.profile_title,
        update_interval_hours: num(v.update_interval_hours),
        support_url: v.support_url.trim() || null,
        web_page_url: v.web_page_url.trim() || null,
        announcements: lines(v.announcements),
        portal_link_login: v.portal_link_login,
        portal_telegram_login: v.portal_telegram_login,
        portal_password_login: v.portal_password_login,
        telegram_bot_username: v.telegram_bot_username.trim() || null,
        remind_usage_percent: list(v.remind_usage_percent).map(Number),
        remind_days_left: list(v.remind_days_left).map(Number),
        notify_admin_events: list(v.notify_admin_events),
        notify_users: v.notify_users,
        discord_webhook_url: v.discord_webhook_url.trim() || null,
        notify_language: v.notify_language,
      }));
      if (saved) { toast('Сохранено'); draw(saved); }
    });
    clear(card).append(form);
  }

  const s = await attempt(() => get('/settings'));
  if (s) draw(s);
}
