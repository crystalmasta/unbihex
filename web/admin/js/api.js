// The API v1 client: access token in memory, refresh token in sessionStorage (closing the tab
// logs out). A 401 refreshes once and retries; a failed refresh sends the admin to the login.

let access = null;
const REFRESH = 'unbihex.refresh';
let onLogout = () => {};

export function setLogoutHandler(f) { onLogout = f; }
export function loggedIn() { return access !== null || sessionStorage.getItem(REFRESH) !== null; }

export class ApiError extends Error {
  constructor(status, code, message) { super(message || code || `HTTP ${status}`); this.status = status; this.code = code; }
}

async function raw(method, path, body) {
  const headers = {};
  if (access) headers.authorization = `Bearer ${access}`;
  if (body !== undefined) headers['content-type'] = 'application/json';
  const resp = await fetch(`/api/v1${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await resp.text();
  const data = text ? JSON.parse(text) : null;
  if (!resp.ok) throw new ApiError(resp.status, data && data.error, data && data.message);
  return data;
}

async function refresh() {
  const token = sessionStorage.getItem(REFRESH);
  if (!token) return false;
  try {
    const t = await raw('POST', '/auth/refresh', { refresh_token: token });
    access = t.access_token;
    sessionStorage.setItem(REFRESH, t.refresh_token);
    return true;
  } catch {
    sessionStorage.removeItem(REFRESH);
    access = null;
    return false;
  }
}

export async function api(method, path, body) {
  if (!access && sessionStorage.getItem(REFRESH)) await refresh();
  try {
    return await raw(method, path, body);
  } catch (e) {
    if (e instanceof ApiError && e.status === 401 && await refresh()) return raw(method, path, body);
    if (e instanceof ApiError && e.status === 401) { access = null; onLogout(); }
    throw e;
  }
}

export async function login(username, password, totp) {
  const r = await raw('POST', '/auth/login', { username, password, totp: totp || undefined });
  access = r.access_token;
  sessionStorage.setItem(REFRESH, r.refresh_token);
  return r.admin;
}

export async function logout() {
  try { await api('POST', '/auth/logout'); } catch { /* already gone */ }
  access = null;
  sessionStorage.removeItem(REFRESH);
}

export const get = (p) => api('GET', p);
export const post = (p, b) => api('POST', p, b);
export const put = (p, b) => api('PUT', p, b);
export const patch = (p, b) => api('PATCH', p, b);
export const del = (p) => api('DELETE', p);
