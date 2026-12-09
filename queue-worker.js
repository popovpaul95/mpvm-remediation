'use strict';

const GRID_PATH = '/api/assets_temporal_readmodel/v1/assets_grid';
const MAX_WAIT_MS = 5 * 60 * 1000;
const EMPTY_RESULT_DELAYS = [250, 350, 600, 1000];

function queueTimeout() {
  return Object.assign(new Error('MP VM не вернул результат очереди за отведённое время.'), { timeout: true });
}

function checkedResponse(response) {
  if (response.status === 408 || response.status === 504) throw queueTimeout();
  if (response.status === 401) throw new Error('MP VM отклонил персональный токен. Проверьте подключение в настройках расширения.');
  if (response.status === 403) throw new Error('У персонального токена недостаточно прав для расчёта очереди.');
  if (!response.ok) throw new Error(`MP VM вернул HTTP ${response.status} при расчёте очереди.`);
  return response;
}

async function decode(response) {
  try { return await response.json(); }
  catch (_) { throw new Error('MP VM вернул некорректный ответ для очереди.'); }
}

function queueUtcOffset() {
  const offset = -new Date().getTimezoneOffset();
  const minutes = Math.abs(offset);
  const sign = offset < 0 ? '-' : '+';
  return `${sign}${String(Math.floor(minutes / 60)).padStart(2, '0')}:${String(minutes % 60).padStart(2, '0')}`;
}

async function globalQueueRows({ origin, token, deadline, pdql, limit, offset }) {
  if (typeof pdql !== 'string' || limit !== 50 || offset !== 0) throw new Error('Очередь поддерживает только глобальный топ-50.');
  const end = Math.min(deadline, Date.now() + MAX_WAIT_MS);
  if (end <= Date.now()) throw queueTimeout();
  const signal = AbortSignal.timeout(Math.max(1, end - Date.now()));
  const headers = { Accept: 'application/json', Authorization: `Bearer ${token}` };
  const request = async (url, init) => {
    try { return await fetch(url, { cache: 'no-store', credentials: 'omit', redirect: 'error', signal, ...init }); }
    catch (_) {
      if (signal.aborted) throw queueTimeout();
      throw new Error('Не удалось подключиться к MP VM из фонового расчёта. Проверьте доступность стенда и сертификат.');
    }
  };
  try {
    const start = await request(origin + GRID_PATH, {
      method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        pdql, selectedGroupIds: [], additionalFilterParameters: { groupIDs: [], assetIDs: [] },
        includeNestedGroups: true, utcOffset: queueUtcOffset(),
      }),
    });
    const job = await decode(checkedResponse(start));
    if (typeof job?.token !== 'string' || !job.token) throw new Error('MP VM не вернул токен запроса очереди.');
    const params = new URLSearchParams({ pdqlToken: job.token, offset: '0', limit: '50' });
    for (let attempt = 0; Date.now() < end; attempt++) {
      const response = await request(`${origin}${GRID_PATH}/data?${params}`, { headers });
      if (response.status !== 404) {
        const result = await decode(checkedResponse(response));
        const rows = result?.records || result?.data || result?.rows;
        if (!Array.isArray(rows) || rows.length > 50 || rows.some(row => !row || typeof row !== 'object' || Array.isArray(row))) {
          throw new Error('MP VM вернул некорректный список групп очереди.');
        }
        return result;
      }
      const delay = Math.min(EMPTY_RESULT_DELAYS[attempt] ?? 2000, end - Date.now());
      if (delay > 0) await new Promise(resolve => setTimeout(resolve, delay));
    }
    throw queueTimeout();
  } catch (error) {
    if (signal.aborted || Date.now() >= end) throw queueTimeout();
    throw error;
  }
}

self.onmessage = ({ data }) => {
  globalQueueRows(data).then(
    result => self.postMessage({ ok: true, data: result }),
    error => self.postMessage({ ok: false, error: error.message, timeout: error.timeout === true }),
  );
};
