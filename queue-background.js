'use strict';

const exactQueue = (() => {
  const PREFIX = 'vr_exact_queue_';
  const REGISTERED = 'vr_queue_registered_origins';
  const ALARM = 'vr-exact-queue-refresh';
  const OFFSCREEN = 'queue-offscreen.html';
  const RUN_TIME = 5 * 60_000;
  const CHECK_INTERVAL = 5 * 60_000;
  const RESULT_GRACE = 10_000;
  const PAUSE = 30 * 60_000;
  const TIMEOUT_ERROR = 'MP VM не вернул точный топ-50 за отведённое время';
  let creatingDocument;
  let scheduleUpdate = Promise.resolve();

  function isLegacyVersion(version) {
    const major = Number.parseInt(version, 10);
    return major > 0 && major < 28;
  }

  async function serverConfig() {
    const config = await chrome.storage.sync.get(['servers', 'host', 'port', 'token']);
    return Array.isArray(config.servers) && config.servers.length ? config.servers : [config];
  }

  async function connectionFor(page, servers) {
    let url;
    try { url = new URL(page); } catch (_) { return null; }
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password) return null;
    const host = url.hostname;
    const server = servers.find(entry => String(entry?.host || '').trim().replace(/^https?:\/\//, '').split('/')[0].split(':')[0].toLowerCase() === host);
    const token = String(server?.token || '').trim();
    if (!token) return null;
    const pageOrigin = url.origin;
    const port = String(server.port || '').trim();
    if (port) {
      if (!/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535) return null;
      url.port = port;
    }
    const origin = url.origin;
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify([origin, token])));
    const hash = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
    return { host, pageOrigin, origin, token, key: PREFIX + hash };
  }

  async function register(params, sender) {
    if (sender.id !== chrome.runtime.id || !sender.tab || sender.frameId !== 0) {
      throw new Error('Очередь доступна со страницы подключённого стенда');
    }
    const connection = await connectionFor(sender.url, await serverConfig());
    if (!connection) throw new Error('Проверьте адрес стенда и персональный токен в настройках расширения');
    const { host, pageOrigin, origin, key } = connection;
    const incomingVersion = String(params.version || '').match(/^\d+(?:\.\d+){1,3}/)?.[0] || '';
    let newStand = false;
    const registered = await updateStored(REGISTERED, saved => {
      const current = saved?.[host];
      newStand = current?.key !== key;
      const version = incomingVersion || (current?.key === key ? current.version : '') || '';
      if (isLegacyVersion(version)) throw new Error('В этой версии MP VM очередь рассчитывается из открытой вкладки');
      if (current?.key === key && current.pageOrigin === pageOrigin && current.version === version) return saved;
      return { ...saved, [host]: { pageOrigin, origin, key, version } };
    });
    if (newStand) reschedule({ refresh: true }).catch(reportFailure);
    return { ...connection, version: registered[host].version };
  }

  function expire(record, now) {
    if (!record?.job || now <= record.job.deadline + RESULT_GRACE) return record;
    return { ...record, job: null, retryAt: record.job.deadline + PAUSE, error: TIMEOUT_ERROR };
  }

  function publicState(key, record) {
    return {
      key,
      snapshot: record?.snapshot || null,
      running: Boolean(record?.job),
      retryAt: record?.retryAt > Date.now() ? record.retryAt : 0,
      error: record?.error || '',
    };
  }

  async function state(params, sender) {
    const { key } = await register(params, sender);
    return publicState(key, await updateStored(key, saved => expire(saved, Date.now())));
  }

  async function ensureOffscreen() {
    if (!creatingDocument) {
      creatingDocument = (async () => {
        const url = chrome.runtime.getURL(OFFSCREEN);
        const exists = chrome.runtime.getContexts
          ? (await chrome.runtime.getContexts({ contextTypes: ['OFFSCREEN_DOCUMENT'], documentUrls: [url] })).length > 0
          : (await clients.matchAll()).some(client => client.url === url);
        if (!exists) await chrome.offscreen.createDocument({
          url: OFFSCREEN,
          reasons: ['WORKERS'],
          justification: 'Расчёт точного топа уязвимостей в отдельном воркере при закрытых вкладках',
        });
      })().finally(() => { creatingDocument = null; });
    }
    return creatingDocument;
  }

  async function launch(connection, window, attemptedWindow = window) {
    const { key, origin, pageOrigin, token, version } = connection;
    const id = key.slice(PREFIX.length) + '.' + crypto.randomUUID();
    let previousWindow;
    const record = await updateStored(key, saved => {
      const now = Date.now();
      const current = expire(saved, now) || {};
      if (current.job || current.retryAt > now) return current;
      if (window && (now >= window.end || current.lastWindow === window.day || current.snapshot?.ts >= window.start)) return saved ? current : undefined;
      previousWindow = current.lastWindow;
      return {
        ...current,
        job: { id, origin, pageOrigin, deadline: Math.min(now + RUN_TIME, window?.end ?? Infinity) },
        retryAt: 0,
        error: '',
        ...(attemptedWindow ? { lastWindow: attemptedWindow.day } : {}),
      };
    });
    if (record?.job?.id !== id) return publicState(key, record);

    let dispatched = false;
    try {
      await ensureOffscreen();
      const current = await connectionFor(pageOrigin, await serverConfig());
      if (current?.key !== key) throw new Error('Подключение MP VM изменилось. Обновите вкладку');
      if (window) {
        const active = quietSchedule(await settings())?.window;
        if (!active || active.start !== window.start || active.end !== window.end) {
          const stored = await updateStored(key, saved => {
            if (saved?.job?.id !== id) return saved;
            const cancelled = { ...saved, job: null };
            if (previousWindow === undefined) delete cancelled.lastWindow;
            else cancelled.lastWindow = previousWindow;
            return cancelled;
          });
          return publicState(key, stored);
        }
      }
      if (Date.now() >= record.job.deadline) throw new Error(TIMEOUT_ERROR);
      dispatched = true;
      const answer = await chrome.runtime.sendMessage({ type: 'vr-queue-work', id, origin, token, version, deadline: record.job.deadline });
      if (!answer?.accepted) throw new Error('Фоновый обработчик очереди не подтвердил запуск');
    } catch (error) {
      const stored = await updateStored(key, saved => saved?.job?.id !== id ? saved : {
        ...saved,
        job: null,
        error: String(error.message || 'Не удалось запустить расчёт').replaceAll(token, '[скрыто]').slice(0, 300),
        retryAt: dispatched ? Date.now() + PAUSE : 0,
      });
      return publicState(key, stored);
    }
    return publicState(key, (await storeGet([key]))[key]);
  }

  async function start(params, sender) {
    const connection = await register(params, sender);
    return launch(connection, null, quietSchedule(await settings())?.window);
  }

  function validQueue(queue) {
    return queue?.scope === 'softs' && queue.minScore === 0 && queue.limit === 50 && !queue.hostIds
      && Array.isArray(queue.groups) && queue.groups.length <= 50 && queue.totalGroups === queue.groups.length
      && Array.isArray(queue.products) && typeof queue.pdql === 'string';
  }

  async function result(message, sender) {
    if (sender.id !== chrome.runtime.id || sender.tab || sender.url !== chrome.runtime.getURL(OFFSCREEN)) return false;
    const hash = /^([a-f0-9]{64})\.[a-f0-9-]{36}$/.exec(message.id)?.[1];
    if (!hash) return false;
    const key = PREFIX + hash;
    const record = (await storeGet([key]))[key];
    if (record?.job?.id !== message.id || record.job.origin !== message.origin) return false;
    const current = await connectionFor(record.job.pageOrigin, await serverConfig());
    let accepted = false;
    await updateStored(key, saved => {
      if (saved?.job?.id !== message.id) return saved;
      const now = Date.now();
      if (current?.key !== key) return { ...saved, job: null };
      const expired = expire(saved, now);
      if (expired !== saved) return expired;
      accepted = true;
      if (validQueue(message.queue)) {
        return { ...saved, job: null, snapshot: { ts: now, queue: message.queue }, retryAt: 0, error: '' };
      }
      return {
        ...saved,
        job: null,
        retryAt: message.timeout === true ? now + PAUSE : 0,
        error: String(message.error || 'MP VM вернул неполный результат очереди').replaceAll(current.token, '[скрыто]').slice(0, 300),
      };
    });
    return accepted;
  }

  function quietSchedule(config, now = new Date()) {
    if (!config.queueAutoEnabled) return null;
    const parseHour = value => /^(?:[01]\d|2[0-3]):[0-5]\d$/.test(value) ? value.split(':').map(Number) : null;
    const from = parseHour(config.queueQuietStart);
    const to = parseHour(config.queueQuietEnd);
    if (!from || !to || config.queueQuietStart === config.queueQuietEnd) return null;
    const start = new Date(now), end = new Date(now);
    start.setHours(...from, 0, 0);
    end.setHours(...to, 0, 0);
    const nextStart = new Date(start);
    if (now >= nextStart) {
      nextStart.setDate(nextStart.getDate() + 1);
      nextStart.setHours(...from, 0, 0);
    }
    if (config.queueQuietStart > config.queueQuietEnd) {
      if (now < end) start.setDate(start.getDate() - 1);
      else end.setDate(end.getDate() + 1);
    }
    const window = now >= start && now < end
      ? { day: `${start.getFullYear()}-${start.getMonth() + 1}-${start.getDate()}`, start: +start, end: +end }
      : null;
    const nextCheck = +now + CHECK_INTERVAL;
    return { window, when: window && nextCheck < window.end ? nextCheck : +nextStart };
  }

  async function refreshQuietWindow(window) {
    const registered = (await storeGet([REGISTERED]))[REGISTERED] || {};
    const servers = await serverConfig();
    for (const stand of Object.values(registered)) {
      if (isLegacyVersion(stand.version)) continue;
      const connection = await connectionFor(stand.pageOrigin, servers);
      if (connection?.key !== stand.key) continue;
      await launch({ ...connection, version: stand.version }, window);
    }
  }

  function reschedule({ refresh = false, replace = false } = {}) {
    const next = scheduleUpdate.catch(() => {}).then(async () => {
      const schedule = quietSchedule(await settings());
      if (chrome.alarms) {
        const alarm = await chrome.alarms.get(ALARM);
        if (!schedule) {
          if (alarm) await chrome.alarms.clear(ALARM);
          return;
        }
        if (replace || !alarm || alarm.periodInMinutes !== undefined) {
          await chrome.alarms.create(ALARM, { when: schedule.when });
        }
      }
      if (refresh && schedule?.window) await refreshQuietWindow(schedule.window);
    });
    scheduleUpdate = next;
    return next;
  }

  const reportFailure = error => log('ERROR', `Очередь MP VM: ${error.message}`);
  const refreshSchedule = () => reschedule({ refresh: true, replace: true }).catch(reportFailure);
  chrome.alarms?.onAlarm.addListener(alarm => {
    if (alarm.name === ALARM) return refreshSchedule();
  });
  chrome.runtime.onStartup?.addListener(refreshSchedule);
  chrome.runtime.onInstalled?.addListener(refreshSchedule);
  chrome.storage.onChanged?.addListener(({ vr_settings: changed }, area) => {
    if (area === 'local' && changed && ['queueAutoEnabled', 'queueQuietStart', 'queueQuietEnd'].some(key =>
      (changed.oldValue?.[key] ?? DEFAULT_SETTINGS[key]) !== (changed.newValue?.[key] ?? DEFAULT_SETTINGS[key]))) return refreshSchedule();
  });
  reschedule({ refresh: true }).catch(reportFailure);
  return { state, start, result };
})();
