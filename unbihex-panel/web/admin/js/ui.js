// Small DOM helpers shared by every page. Text always goes in as text, never as HTML.

/** h('div.card', {onclick}, child, 'text', ...) — tag with optional .classes and #id. */
export function h(spec, attrs, ...children) {
  const [tag, ...rest] = spec.split(/(?=[.#])/);
  const el = document.createElement(tag || 'div');
  for (const r of rest) { if (r[0] === '.') el.classList.add(r.slice(1)); else el.id = r.slice(1); }
  if (attrs !== null && attrs !== undefined && (typeof attrs !== 'object' || attrs instanceof Node || Array.isArray(attrs))) { children.unshift(attrs); attrs = null; }
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (k === 'style') Object.assign(el.style, v); // CSSOM: allowed by the CSP, unlike style attributes
    else if (k === 'checked') el.checked = !!v;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

export function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }

let toastTimer = null;
/** A short message at the corner; `bad` for errors. */
export function toast(text, bad = false) {
  document.querySelectorAll('.toast').forEach((t) => t.remove());
  const t = h(`div.toast${bad ? '.bad' : ''}`, text);
  document.body.append(t);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.remove(), bad ? 6000 : 2500);
}

/** Runs `f`; an error becomes a red toast. Returns what `f` returned, or undefined. */
export async function attempt(f) {
  try { return await f(); } catch (e) { toast(e.message || String(e), true); return undefined; }
}

/** A modal with `content`; returns `close()`. A click outside, Esc, × and leaving the page close it. */
export function modal(title, content) {
  const back = h('div.modal-back');
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  const close = () => {
    back.remove();
    document.removeEventListener('keydown', onKey);
    window.removeEventListener('hashchange', close);
  };
  back.addEventListener('click', (e) => { if (e.target === back) close(); });
  document.addEventListener('keydown', onKey);
  window.addEventListener('hashchange', close);
  const x = h('button.modal-x', { type: 'button', title: 'Закрыть', onclick: close }, '×');
  back.append(h('div.modal', h('div.modal-head', h('h2', title), x), content));
  document.body.append(back);
  return close;
}

export function confirmDo(text) { return window.confirm(text); }

/** Bytes as `1.5 GB`; `∞` for null. */
export function bytes(n) {
  if (n === null || n === undefined) return '∞';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0; let v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${u[i]}`;
}

/** GB in a form → bytes; empty → null. */
export function gbToBytes(s) { const v = String(s).trim(); return v === '' ? null : Math.round(Number(v) * 1024 ** 3); }
export function bytesToGb(n) { return n === null || n === undefined ? '' : String(+(n / 1024 ** 3).toFixed(2)); }

/** Unix seconds as a local date and time; `—` for null. */
export function date(t) { return t ? new Date(t * 1000).toLocaleString() : '—'; }
export function day(t) { return t ? new Date(t * 1000).toLocaleDateString() : '—'; }
/** `<input type=date>` value ↔ unix seconds (end of that day, local). */
export function dateInput(t) { if (!t) return ''; const d = new Date(t * 1000); return d.toISOString().slice(0, 10); }
export function fromDateInput(s) { return s ? Math.floor(new Date(`${s}T23:59:59`).getTime() / 1000) : null; }

export function status(s) { return h(`span.chip.s-${s}`, s); }

/** A table: `cols` are [title, row => cell]; `onRow` makes rows clickable. */
export function table(cols, rows, onRow) {
  return h('table',
    h('thead', h('tr', cols.map(([t]) => h('th', t)))),
    h('tbody', rows.map((r) => h(onRow ? 'tr.click' : 'tr', onRow ? { onclick: () => onRow(r) } : null, cols.map(([, f]) => h('td', f(r)))))),
  );
}

/** A labelled input; `opts.type`, `opts.value`, `opts.options` (select: [value, text]). */
export function field(label, name, opts = {}) {
  let input;
  if (opts.options) {
    input = h('select', { name }, opts.options.map(([v, t]) => h('option', { value: v, selected: String(v) === String(opts.value ?? '') }, t)));
  } else if (opts.type === 'textarea') {
    input = h('textarea', { name, value: opts.value ?? '' });
  } else if (opts.type === 'checkbox') {
    input = h('input', { type: 'checkbox', name, checked: !!opts.value });
  } else {
    input = h('input', { name, type: opts.type || 'text', value: opts.value ?? '', placeholder: opts.placeholder, required: opts.required, min: opts.min, step: opts.step });
  }
  return h(opts.wide ? 'label.wide' : 'label', label, input);
}

/** The values of a form by input name; checkboxes are booleans. */
export function values(form) {
  const out = {};
  for (const el of form.querySelectorAll('input, select, textarea')) {
    if (!el.name) continue;
    out[el.name] = el.type === 'checkbox' ? el.checked : el.value;
  }
  return out;
}

/** Empty string → null, else a number. */
export function num(s) { const v = String(s ?? '').trim(); return v === '' ? null : Number(v); }

/** A bar chart of `[label, value]`. */
export function chart(points) {
  const max = Math.max(1, ...points.map(([, v]) => v));
  return h('div.chart', points.map(([l, v]) => h('i', { title: `${l}: ${bytes(v)}`, style: { height: `${Math.max(1, (v / max) * 100)}%` } })));
}

/** How much of a limit is used. */
export function usageBar(used, limit) {
  const p = limit ? Math.min(100, (used / limit) * 100) : 0;
  return h('div.bar', h('i', { style: { width: `${p}%` } }));
}

/** An `<img>` of an SVG string (a data URL: allowed by the CSP, unlike inline SVG markup). */
export function svgImage(svg, size = 220) {
  const bytes = new TextEncoder().encode(svg);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return h('img', { src: `data:image/svg+xml;base64,${btoa(bin)}`, width: size, height: size, alt: 'QR' });
}

export function copy(text) { navigator.clipboard.writeText(text).then(() => toast('Скопировано')); }
