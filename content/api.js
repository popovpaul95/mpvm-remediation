'use strict';
// Доступ к API MaxPatrol VM со страницы стенда: тот же origin, Bearer-токен из настроек.
// Никакого OAuth и cookie-сессий: токен создается в PT MC (Токены доступа).
window.VR = window.VR || {};
(function (VR) {
  let cfg = null, servers = [];
  let connectionChanged = false;
  let contextLost = false;
  const runtimeId = chrome.runtime.id;
  const GRID = '/api/assets_temporal_readmodel/v1/assets_grid';
  const SYSTEM_INFO = '/api/deployment_configuration/v1/system_info';
  const pendingPdql = new Map();
  const pollDelays = [250, 350, 600, 1000];
  const normHost = v => String(v || '').trim().replace(/^https?:\/\//, '').split('/')[0].split(':')[0].toLowerCase();

  // Настройки: список серверов servers: [{host, port, token}]; старые ключи host/port/token читаются как один сервер.
  // Для страницы выбирается сервер с адресом, равным hostname вкладки, поэтому расширение работает на нескольких стендах сразу.
  VR.normalizeServers = c => {
    if (c && Array.isArray(c.servers) && c.servers.length) return c.servers.filter(s => s && s.host).map(s => ({ host: normHost(s.host), port: String(s.port || '').trim(), token: String(s.token || '').trim() }));
    return c && c.host ? [{ host: normHost(c.host), port: String(c.port || '').trim(), token: String(c.token || '').trim() }] : [];
  };
  VR.pickServer = (list, hostname) => { const h = String(hostname || '').toLowerCase(); return (list || []).find(s => s.host === h) || null; };
  const readServers = () => new Promise(resolve => chrome.storage.sync.get(['servers', 'host', 'port', 'token'], c => resolve(VR.normalizeServers(c || {}))));
  VR.loadConfig = async () => {
    servers = await readServers();
    cfg = VR.pickServer(servers, location.hostname) || {};
    return cfg;
  };
  VR.checkConnectionChange = async () => {
    const updated = VR.pickServer(await readServers(), location.hostname) || {};
    if (['host', 'port', 'token'].some(field => cfg?.[field] !== updated[field])) {
      connectionChanged = true;
      pendingPdql.clear();
      VR.clearDrillCache?.();
    }
  };
  VR.config = () => cfg || {};
  VR.servers = () => servers.map(s => ({ host: s.host, port: s.port }));

  // Для открытой страницы есть сервер в настройках?
  VR.isConfiguredHost = () => !!cfg?.host;

  const base = (connection = cfg) => {
    const url = new URL(location.href);
    if (connection?.port) url.port = connection.port;
    return url.origin;
  };
  const headers = (connection = cfg) => ({ Authorization: 'Bearer ' + String(connection?.token || '').trim(), Accept: 'application/json' });
  VR.contextUnavailable = () => contextLost || Boolean(runtimeId && !chrome.runtime?.id);
  const contextError = () => new Error('Вкладка потеряла связь с расширением Chrome. Обновите вкладку MaxPatrol VM');
  const ensureConnection = () => {
    if (VR.contextUnavailable()) throw contextError();
    if (connectionChanged) throw new Error('Настройки подключения изменились. Обновите вкладку MaxPatrol VM перед продолжением');
  };

  async function req(method, path, body, explicitConnection) {
    if (!explicitConnection) ensureConnection();
    const connection = explicitConnection || cfg;
    if (!connection?.token) throw new Error('Не задан персональный токен (настройки расширения)');
    const origin = base(connection);
    const requestHeaders = headers(connection);
    if (body != null) requestHeaders['Content-Type'] = 'application/json';
    const signal = AbortSignal.timeout(60000);
    let r, text;
    try {
      r = await fetch(origin + path, { method, headers: requestHeaders, body: body != null ? JSON.stringify(body) : undefined, signal });
      text = await r.text();
    } catch (e) {
      if (signal.aborted) throw new Error(`Сервер не ответил за 60 секунд: ${method} ${path.split('?')[0]}${method !== 'GET' && path !== GRID ? '. Результат операции неизвестен; проверьте состояние перед повтором' : ''}`);
      throw new Error(`Сервер ${origin} недоступен (${e.message}). API отвечает на порту интерфейса: оставьте поле «Порт» в настройках расширения пустым`);
    }
    if (!r.ok) {
      if (r.status === 401) throw new Error('401: токен не принят. Проверьте персональный токен в настройках расширения');
      if (r.status === 403) throw new Error('403: недостаточно прав у токена для этой операции');
      throw new Error(`HTTP ${r.status}: ${text.slice(0, 200)}`);
    }
    const ct = r.headers.get('content-type') || '';
    if (ct.includes('text/html')) throw new Error('API вернул HTML вместо данных. Проверьте вход на стенд и настройки подключения');
    return ct.includes('json') && text ? JSON.parse(text) : text;
  }
  VR.get = (path, params) => req('GET', path + (params ? '?' + new URLSearchParams(params).toString() : ''));
  async function write(method, path, body) {
    // assets_grid — читающий POST. После остальных операций старые выборки не переиспользуем,
    // в том числе при таймауте, когда результат записи неизвестен.
    const invalidate = () => {
      if (path === GRID) return;
      pendingPdql.clear();
      VR.clearDrillCache?.();
    };
    invalidate();
    try { return await req(method, path, body); } finally { invalidate(); }
  }
  VR.post = (path, body) => write('POST', path, body);
  VR.put = (path, body) => write('PUT', path, body);
  VR.del = path => write('DELETE', path);

  function utcOffset() {
    const off = -new Date().getTimezoneOffset(), s = off >= 0 ? '+' : '-';
    return `${s}${String(Math.floor(Math.abs(off) / 60)).padStart(2, '0')}:${String(Math.abs(off) % 60).padStart(2, '0')}`;
  }

  // PDQL в два шага: токен запроса, затем строки. Пока результат не готов, сервер отдает 404.
  async function runPdql(pdql, limit, offset, origin, requestHeaders, timezone) {
    const deadline = Date.now() + 300000;
    const r1 = await VR.post(GRID, {
      pdql, selectedGroupIds: [], additionalFilterParameters: { groupIDs: [], assetIDs: [] }, includeNestedGroups: true, utcOffset: timezone,
    });
    const token = r1?.token;
    if (!token) throw new Error('PDQL: сервер не вернул токен запроса');
    const url = `${origin}${GRID}/data?pdqlToken=${encodeURIComponent(token)}&offset=${offset}&limit=${limit}`;
    for (let i = 0; Date.now() < deadline; i++) {
      if (VR.contextUnavailable()) throw contextError();
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      const signal = AbortSignal.timeout(remaining);
      let r;
      try {
        // 404 здесь означает «ещё не готово»: промежуточный ответ нельзя брать из HTTP-кэша.
        r = await fetch(url, { headers: requestHeaders, cache: 'no-store', signal });
        if (r.ok) return await r.json();
      } catch (e) {
        if (signal.aborted) break;
        throw new Error(`PDQL: не удалось получить результат (${e.message})`);
      }
      if (r.status !== 404) throw new Error(`PDQL: HTTP ${r.status}`);
      const delay = Math.min(pollDelays[i] ?? 2000, deadline - Date.now());
      if (delay > 0) await new Promise(r => setTimeout(r, delay));
    }
    throw new Error('PDQL: сервер не вернул результат за 5 минут. Уменьшите выборку или повторите запрос позже');
  }

  VR.pdql = async (pdql, limit = 100, offset = 0, { fresh = false } = {}) => {
    ensureConnection();
    const origin = base(), requestHeaders = headers(), timezone = utcOffset();
    const key = JSON.stringify([origin, requestHeaders.Authorization, timezone, pdql, limit, offset]);
    const active = pendingPdql.get(key);
    if (active && !fresh) return active;
    const request = runPdql(pdql, limit, offset, origin, requestHeaders, timezone);
    pendingPdql.set(key, request);
    try { return await request; }
    finally { if (pendingPdql.get(key) === request) pendingPdql.delete(key); }
  };

  VR.systemInfo = () => VR.get(SYSTEM_INFO);

  // ── Поколение интерфейса и версия продукта ────────────────────────────────
  // 28.0: Koobiq, маршруты /mpx/..., вертикальное меню <platform-nav-bar>; 27.x: hash-маршруты #/..., горизонтальное
  // меню <ipn-navbar> (shadow DOM). Определяется по странице, чтобы работать до ответа сервера о версии.
  VR.isLegacyUi = () => {
    try {
      if (typeof document !== 'undefined' && document.querySelector && document.querySelector('ipn-navbar')) return true;
      return /^#\//.test(String(location.hash || '')) && !/^\/mpx(\/|$)/.test(String(location.pathname || ''));
    } catch (_) { return false; }
  };
  // Параметры страницы: в 28.0 они в строке запроса, в 27.x внутри hash (#/assets?assetId=...)
  VR.pageParams = () => {
    const q = new URLSearchParams(String(location.search || ''));
    const h = String(location.hash || ''); const i = h.indexOf('?');
    if (i !== -1) new URLSearchParams(h.slice(i + 1)).forEach((v, k) => { if (!q.has(k)) q.set(k, v); });
    return q;
  };
  // Версия продукта с кэшем: { version: '27.6.33103', major: 27, minor: 6 }
  let productCache = null;
  VR.product = async () => {
    if (productCache) return productCache;
    const d = await VR.systemInfo();
    const version = String(d?.productVersion || d?.version || '');
    const m = version.match(/^(\d+)(?:\.(\d+))?/);
    productCache = { version, major: m ? parseInt(m[1], 10) : 0, minor: m && m[2] ? parseInt(m[2], 10) : 0 };
    return productCache;
  };
  VR.productCached = () => productCache;
  VR.resetProduct = () => { productCache = null; defaultQueryId = null; };
  // Теги активов появились в 28.0: до ответа о версии судим по поколению интерфейса
  VR.hasAssetTags = () => productCache ? productCache.major >= 28 : !VR.isLegacyUi();
  VR.requireAssetTags = () => { if (!VR.hasAssetTags()) throw new Error(`Теги активов появились в MaxPatrol VM 28.0${productCache ? ' (на сервере ' + productCache.version + ')' : ''}: на этой версии операция недоступна`); };
  // Список активов 27.x открывает PDQL из адреса только вместе с идентификатором сохраненного запроса («Все активы»)
  let defaultQueryId = null;
  VR.defaultQueryId = () => defaultQueryId;
  VR.ensureDefaultQuery = async () => {
    if (defaultQueryId || !VR.isLegacyUi()) return defaultQueryId;
    try { const d = await VR.get('/api/assets_temporal_readmodel/v1/stored_queries/folders/queries'); defaultQueryId = d?.nodes?.[0]?.id || null; }
    catch (e) { console.warn('[vr] запрос «Все активы» не получен:', e.message); }
    return defaultQueryId;
  };

  VR.getVal = (obj, key) => {
    if (obj == null) return '';
    if (Object.prototype.hasOwnProperty.call(obj, key)) return obj[key];
    const dot = key.indexOf('.');
    if (dot !== -1) { const h = key.slice(0, dot), t = key.slice(dot + 1); if (Object.prototype.hasOwnProperty.call(obj, h) && typeof obj[h] === 'object') return VR.getVal(obj[h], t); }
    return '';
  };
  VR.rowVal = (rec, k) => { const v = VR.getVal(rec, k); if (v && typeof v === 'object') return v.displayName ?? v.name ?? v.value ?? ''; return v ?? ''; };
  VR.num = v => { if (v == null || v === '') return null; const n = parseFloat(String(v).replace(',', '.')); return Number.isFinite(n) ? n : null; };
  VR.bool = v => v === true || v === 'True' || v === 'true';
  VR.rows = d => d?.records || d?.data || d?.rows || [];

  // Внешние источники через service worker
  VR.ext = (op, params) => new Promise((resolve, reject) => {
    if (VR.contextUnavailable()) return reject(contextError());
    if (op === 'queue-state' || op === 'queue-start') {
      try { ensureConnection(); } catch (error) { reject(error); return; }
    }
    const reportError = message => {
      if (VR.contextUnavailable() || /extension context invalidated/i.test(message)) {
        contextLost = true;
        reject(contextError());
      } else reject(new Error(message));
    };
    const timer = setTimeout(() => reportError(`Расширение не ответило: ${op}. ${/^jira-(create|attach)$/.test(op) ? 'Результат операции неизвестен; проверьте Jira перед повтором' : 'Обновите страницу и повторите запрос'}`), op === 'enrich' ? 180000 : 70000);
    try {
      chrome.runtime.sendMessage({ type: 'ext', op, params: params || {} }, resp => {
        clearTimeout(timer);
        if (VR.contextUnavailable()) return reportError('');
        if (chrome.runtime.lastError) return reportError(chrome.runtime.lastError.message);
        if (resp && resp.ok) resolve(resp.result); else reject(new Error(resp?.error || 'Нет ответа от расширения'));
      });
    } catch (e) {
      clearTimeout(timer);
      reportError(e.message);
    }
  });

  // Проверка подключения по запросу из popup
  chrome.runtime.onMessage.addListener((msg, _s, sendResponse) => {
    if (!msg || msg.type !== 'vr-ping') return false;
    readServers().then(list => req('GET', SYSTEM_INFO, undefined, VR.pickServer(list, location.hostname) || {}))
      .then(d => sendResponse({ ok: true, version: d?.productVersion || d?.version || '?' }))
      .catch(e => sendResponse({ ok: false, error: e.message }));
    return true;
  });
})(window.VR);
