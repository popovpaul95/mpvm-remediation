import { test, expect } from '@playwright/test';
import fs from 'node:fs';

async function open(page) {
  await page.goto('/tests/uitest/');
  await page.locator('#vr-menu-item').click();
}
async function overview(page) {
  await page.locator('#m-run').click();
  await expect(page.locator('#m-run')).toBeEnabled();
}
test.beforeEach(async ({ context }) => {
  await context.route('**/*', route => new URL(route.request().url()).hostname === '127.0.0.1' ? route.continue() : route.abort());
});

async function openWithDeferredSnapshots(page) {
  await page.goto('/tests/uitest/');
  await expect(page.locator('#vr-menu-item')).toBeVisible();
  await page.evaluate(async () => {
    const ext = VR.ext;
    const ts = Date.now();
    const queue = await VR.queue({ scope: 'packages' });
    const snapshots = {
      queue: { ts, value: { queue, scope: 'packages', minScore: '7', limit: 50, pageLimit: true } },
      assetRisk: { ts, value: { ...await VR.assetRisk({}), importance: 'H' } },
    };
    const pending = new Map();
    window.__cacheReads = [];
    window.__cacheWrites = new Map();
    window.__finishSnapshot = key => pending.get(key)(snapshots[key] || null);
    VR.ext = (op, args) => {
      if (op === 'cache-set') window.__cacheWrites.set(args.key.split('|').at(-1), args.value);
      if (op !== 'cache-get') return ext(op, args);
      const key = args.key.split('|').at(-1);
      window.__cacheReads.push(key);
      return new Promise(resolve => pending.set(key, resolve));
    };
  });
  await page.locator('#vr-menu-item').click();
}

test('Снимки: читается только активная вкладка, возврат использует уже начатую загрузку', async ({ page }) => {
  await openWithDeferredSnapshots(page);
  const reads = () => page.evaluate(() => window.__cacheReads);
  expect(await reads()).toEqual(['metrics']);
  await page.locator('#tab-assets').click();
  await page.locator('#tab-overview').click();
  await page.locator('#tab-assets').click();
  await page.locator('#tab-overview').click();
  expect(await reads()).toEqual(['metrics', 'assetRisk']);

  await page.evaluate(() => window.__finishSnapshot('assetRisk'));
  await expect(page.locator('#a-out table')).toHaveCount(0);
  await page.locator('#tab-assets').click();
  await expect(page.locator('#a-info')).toContainText('снимок от');
  await expect(page.locator('#a-out table').filter({ hasText: 'Узел (карточка)' })).toBeVisible();
  await expect(page.locator('#a-imp')).toHaveValue('H');
  await expect(page.locator('#r-csv')).toBeEnabled();
  expect(await reads()).toEqual(['metrics', 'assetRisk']);
});

test('Очередь: поздний снимок не прерывает ручной запрос с выбранным фильтром', async ({ page }) => {
  await openWithDeferredSnapshots(page);
  await page.evaluate(async () => {
    const result = await VR.queue({ scope: 'packages' });
    VR.queue = () => new Promise(resolve => { window.__finishQueue = () => resolve(result); });
  });
  await page.locator('#q-scope').evaluate(element => { element.value = 'packages'; });
  await page.locator('#q-min').evaluate(element => { element.value = '7'; });
  await page.locator('#tab-queue').click();
  await expect.poll(() => page.evaluate(() => window.__cacheReads.includes('queue'))).toBe(true);
  await page.locator('#q-run').click();
  await expect(page.locator('#q-run')).toBeDisabled();
  await page.evaluate(() => window.__finishSnapshot('queue'));
  await expect(page.locator('#q-info')).toContainText('PDQL выполняется');
  await expect(page.locator('#q-scope')).toHaveValue('packages');
  await expect(page.locator('#q-out table')).toHaveCount(0);

  await page.locator('#q-limit').fill('140');
  await page.evaluate(() => window.__finishQueue());
  await expect(page.locator('#q-info')).toContainText('Загружено групп:');
  await expect(page.locator('#q-limit')).toHaveValue('140');
  const stored = await page.evaluate(() => window.__cacheWrites.get('queue'));
  expect(stored).toMatchObject({ scope: 'packages', minScore: '7', limit: 50 });

  for (const [area, limit] of [['all', '140'], ['priority', '50']]) {
    await page.locator('#q-host-scope').selectOption(area);
    await page.locator('#q-limit').fill(limit);
    await page.locator('#q-run').click();
    await expect(page.locator('#q-run')).toBeDisabled();
    await page.evaluate(() => window.__finishQueue());
    await expect(page.locator('#q-run')).toBeEnabled();
    expect(await page.evaluate(() => window.__cacheWrites.get('queue'))).toEqual(stored);
  }
});

for (const [label, snapshot] of [['по 10 активам', { priority: true }], ['из 120 групп', { limit: 120 }], ['со старой сортировкой', { pageLimit: false }], ['с глобальным топ-50 в старом кэше', {}]]) {
  test(`Очередь по умолчанию запрашивает топ-50 по всей базе при сохранённом снимке ${label}`, async ({ page }) => {
    await open(page);
    await page.evaluate(async ({ priority = false, limit = 50, pageLimit = true }) => {
      const queue = { ...await VR.queue({ scope: 'softs' }), limit };
      if (priority) queue.hostIds = ['2e5569fb-4940-0001-0000-0000000000e9'];
      localStorage.setItem(`vr_cache_${location.hostname}|queue`, JSON.stringify({
        ts: Date.now(), value: { queue, scope: 'softs', minScore: '0', limit, priority, pageLimit },
      }));
      const ext = VR.ext;
      window.__queueMessages = [];
      VR.ext = (op, args) => {
        if (op.startsWith('queue-') || args?.key?.endsWith('|queue')) window.__queueMessages.push(op);
        return ext(op, args);
      };
      VR.queue = window.__realTransport.queue;
      window.__queueQueries = [];
      VR.pdql = async (pdql, limit, offset) => {
        window.__queueQueries.push({ pdql, limit, offset });
        const records = Array.from({ length: limit }, (_, i) => ({ Soft: `Пакет ${i + 1}`, Ver: '1.0', N: limit - i, Hosts: 1 }));
        return { records };
      };
    }, snapshot);
    await page.locator('#tab-queue').click();
    await expect.poll(() => page.evaluate(() => window.__queueMessages.includes('queue-state'))).toBe(true);
    await expect(page.locator('#q-host-scope')).toHaveValue('all');
    await expect(page.locator('#q-scope')).toHaveValue('softs');
    await expect(page.locator('#q-limit')).toHaveValue('50');
    await expect(page.locator('#q-out table')).toHaveCount(0);

    await page.locator('#q-run').click();
    const groups = page.locator('#q-out tr[data-soft]');
    await expect(groups).toHaveCount(50);
    await expect(groups.first()).toHaveAttribute('data-soft', 'Пакет 1');
    const calls = await page.evaluate(() => window.__queueQueries);
    expect(calls).toEqual([{ pdql: expect.stringMatching(/sort\(Risk desc, Soft asc, Ver asc\) \| limit\(50\)$/), limit: 50, offset: 0 }]);
    expect(calls[0].pdql).not.toContain('Host.@Id in [');
    const messages = await page.evaluate(() => window.__queueMessages);
    expect(messages.filter(op => op === 'queue-start')).toHaveLength(1);
    expect(messages).not.toContain('cache-get');
  });
}

test('Очередь 27.6 получает точный топ-50 из вкладки с cookie сессии даже до ответа о версии', async ({ page, context }) => {
  await page.goto('/tests/uitest/?ui=legacy#/assets');
  await expect(page.locator('#vr-menu-item')).toBeVisible();
  await context.addCookies([{ name: 'test-session', value: 'active', url: new URL(page.url()).origin }]);
  const requests = [];
  await page.route('**/assets_grid**', async route => {
    const request = route.request();
    const method = request.method();
    const cookie = (await request.allHeaders()).cookie;
    const params = new URL(request.url()).searchParams;
    requests.push(method === 'POST'
      ? { method, cookie, pdql: request.postDataJSON().pdql }
      : { method, cookie, token: params.get('pdqlToken'), limit: params.get('limit'), offset: params.get('offset') });
    if (cookie !== 'test-session=active') return route.fulfill({ status: 500, json: {} });
    return route.fulfill({ json: method === 'POST' ? { token: 'test-query' }
      : { records: [{ Soft: 'ПО для 27.6', Ver: '1.0', N: 2, Hosts: 1 }] } });
  });
  await page.evaluate(() => {
    VR.systemInfo = () => new Promise(resolve => {
      window.__finishLegacyVersion = () => resolve({ productVersion: '27.6.33103' });
    });
    VR.queue = window.__realTransport.queue;
    VR.pdql = window.__realTransport.pdql;
    const ext = VR.ext;
    window.__legacyQueueMessages = [];
    VR.ext = (op, args) => {
      if (op.startsWith('queue-')) window.__legacyQueueMessages.push(op);
      return ext(op, args);
    };
  });

  await page.locator('#vr-menu-item').click();
  await page.locator('#tab-queue').click();
  await page.locator('#q-run').click();
  await expect(page.locator('#q-out tr[data-soft]')).toHaveAttribute('data-soft', 'ПО для 27.6');
  expect(await page.evaluate(() => VR.productCached())).toBeNull();
  expect(await page.evaluate(() => window.__legacyQueueMessages)).toEqual([]);
  expect(requests).toEqual([
    { method: 'POST', cookie: 'test-session=active', pdql: expect.stringMatching(/sort\(Risk desc, Soft asc, Ver asc\) \| limit\(50\)$/) },
    { method: 'GET', cookie: 'test-session=active', token: 'test-query', limit: '50', offset: '0' },
  ]);
  expect(requests[0].pdql).not.toContain('Host.@Id in [');
  await page.evaluate(() => window.__finishLegacyVersion());
  await expect(page.locator('#sub')).toContainText('27.6.33103');
  expect(await page.evaluate(() => window.__legacyQueueMessages)).toEqual([]);
});

test('Общий топ-50 показывает прежнюю дату во время расчёта и паузы и обновляется в обеих вкладках', async ({ page, context }) => {
  await open(page);
  const previous = await page.evaluate(async () => {
    const queue = await VR.queue({ scope: 'softs' });
    const ts = Date.now() - 3 * 24 * 60 * 60 * 1000;
    window.__setSharedQueueState({ snapshot: { ts, queue } });
    const refreshed = { ...queue, groups: queue.groups.map((group, i) => i ? group : { ...group, soft: 'Обновлённое ПО' }) };
    VR.queue = () => new Promise(resolve => { window.__finishSharedRefresh = () => resolve(refreshed); });
    return { date: VR.fmtDateTime(ts), software: queue.groups[0].soft };
  });
  const another = await context.newPage();
  await open(another);
  await Promise.all([page, another].map(tab => tab.locator('#tab-queue').click()));
  for (const tab of [page, another]) {
    await expect(tab.locator('#q-snapshot')).toContainText(previous.date);
    await expect(tab.locator('#q-out')).toContainText(previous.software);
  }
  await page.locator('#q-out .row-action').nth(1).click();
  await page.locator('#d-note').fill('Комментарий к группе');

  await page.locator('#q-run').click();
  await expect.poll(() => page.evaluate(() => typeof window.__finishSharedRefresh)).toBe('function');
  for (const tab of [page, another]) {
    await expect(tab.locator('#q-run')).toBeDisabled();
    await expect(tab.locator('#q-info')).toContainText('общий расчёт');
    await expect(tab.locator('#q-snapshot')).toContainText(previous.date);
  }
  await page.evaluate(() => window.__finishSharedRefresh());
  for (const tab of [page, another]) {
    await expect(tab.locator('#q-out')).toContainText('Обновлённое ПО');
    await expect(tab.locator('#q-snapshot')).not.toContainText(previous.date);
    await expect(tab.locator('#q-run')).toBeEnabled();
  }
  await expect(page.locator('#d-note')).toHaveValue('Комментарий к группе');

  const freshDate = await page.locator('#q-snapshot').textContent();
  await page.evaluate(() => window.__setSharedQueueState({ retryAt: Date.now() + 3000, error: 'Таймаут контрольного запроса' }));
  for (const tab of [page, another]) {
    await expect(tab.locator('#q-run')).toBeDisabled();
    await expect(tab.locator('#q-info')).toContainText('Пауза до');
    await expect(tab.locator('#q-err')).toContainText('Таймаут контрольного запроса');
    await expect(tab.locator('#q-snapshot')).toHaveText(freshDate);
    await expect(tab.locator('#q-out')).toContainText('Обновлённое ПО');
  }
  for (const tab of [page, another]) await expect(tab.locator('#q-run')).toBeEnabled();
});

test('Подтверждённый запуск держит кнопку заблокированной до получения топа', async ({ page }) => {
  await open(page);
  await page.evaluate(async () => {
    const queue = await VR.queue({ scope: 'softs' });
    const ext = VR.ext;
    const pending = [];
    let holdReads = false;
    window.__holdQueueReads = () => { holdReads = true; };
    window.__releaseQueueReads = () => {
      holdReads = false;
      pending.splice(0).forEach(resolve => resolve());
    };
    VR.ext = async (op, args) => {
      if (op === 'queue-state' && holdReads) await new Promise(resolve => pending.push(resolve));
      const state = await ext(op, args);
      if (op === 'queue-state') window.__queueReadDone = true;
      if (op === 'queue-start') window.__queueStartDone = true;
      return state;
    };
    VR.queue = () => new Promise(resolve => { window.__finishSharedRefresh = () => resolve(queue); });
  });
  await page.locator('#tab-queue').click();
  await expect.poll(() => page.evaluate(() => window.__queueReadDone)).toBe(true);
  await page.evaluate(() => window.__holdQueueReads());
  await page.locator('#q-run').click();
  await expect.poll(() => page.evaluate(() => window.__queueStartDone)).toBe(true);
  await expect(page.locator('#q-run')).toBeDisabled();
  await expect(page.locator('#q-out table')).toHaveCount(0);
  await page.evaluate(() => {
    window.__releaseQueueReads();
    window.__finishSharedRefresh();
  });
  await expect(page.locator('#q-out table')).toBeVisible();
  await expect(page.locator('#q-run')).toBeEnabled();
});

test('Тихое окно проверяет границы и сохраняет интервал через полночь', async ({ page }) => {
  await open(page);
  await page.locator('#tab-settings').click();
  await expect(page.locator('#s-crit')).toHaveValue('1');
  await expect(page.locator('#s-queue-auto')).toBeChecked();
  await expect(page.locator('#s-queue-start')).toHaveValue('02:00');
  await expect(page.locator('#s-queue-end')).toHaveValue('04:00');

  await page.locator('#s-queue-start').fill('04:00');
  await page.locator('#s-save').click();
  await expect(page.locator('#s-info')).toContainText('разное время');

  await page.locator('#s-queue-start').fill('23:30');
  await page.locator('#s-queue-end').fill('01:30');
  await page.locator('#s-save').click();
  await expect(page.locator('#s-info')).toHaveText('сохранено');
  const saved = await page.evaluate(() => VR.ext('settings-get'));
  expect(saved).toMatchObject({ queueAutoEnabled: true, queueQuietStart: '23:30', queueQuietEnd: '01:30' });
});

test('SLA: повторный клик без запроса, явное обновление и пересчёт показателей сбрасывают снимок', async ({ page }) => {
  await open(page); await overview(page);
  // Загружаем настоящую логику: фикстура подменяет drill, а здесь проверяется настоящий кэш.
  await page.addScriptTag({ content: fs.readFileSync(new URL('../content/logic.js', import.meta.url), 'utf8') });
  await page.evaluate(() => {
    window.__calls = 0;
    VR.pdql = async () => { window.__calls++; return { records: Array.from({ length: 7 }, (_, i) => ({ Name: `Тест ${i}`, Score: 7, St: 'new', Found: '2026-01-01', Sev: 'high' })) }; };
    VR.metrics = async () => { throw new Error('test refresh'); };
  });
  const widget = page.locator('[data-drill="overdue"]').first();
  await widget.click();
  await expect(page.locator('#m-drill table tr')).toHaveCount(8);
  await page.locator('#m-drill .x').click(); await widget.click();
  await expect(page.locator('#m-drill')).toContainText('Сохранённая выборка');
  expect(await page.evaluate(() => window.__calls)).toBe(1);
  await page.locator('#m-drill [data-a=refresh]').click();
  await expect(page.locator('#m-drill')).not.toContainText('Сохранённая выборка');
  expect(await page.evaluate(() => window.__calls)).toBe(2);
  await overview(page);
  await page.locator('#m-drill .x').click(); await widget.click();
  await expect(page.locator('#m-drill table')).toBeVisible();
  expect(await page.evaluate(() => window.__calls)).toBe(3);
});

test('Детали группы доступны до EPSS/KEV, поздний ответ сохраняет ввод и выбранную группу', async ({ page }) => {
  await open(page); await page.locator('#tab-queue').click();
  await page.locator('#q-run').click(); await expect(page.locator('#q-run')).toBeEnabled();
  await page.evaluate(() => {
    const ext = VR.ext;
    window.__enrich = [];
    VR.ext = (op, args) => op === 'enrich' ? new Promise(resolve => window.__enrich.push(() => resolve({ results: Object.fromEntries(args.cves.map(cve => [cve, { kev: true, epss: { epss: 0.5 } }])) }))) : ext(op, args);
  });
  await page.locator('#q-out .row-action').first().click();
  await expect(page.locator('#d-csv')).toBeEnabled();
  await expect(page.locator('#d-jira')).toBeDisabled();
  await page.locator('#d-note').fill('Комментарий сохраняется');
  await page.evaluate(() => window.__enrich.shift()());
  await expect(page.locator('#d-jira')).toBeEnabled();
  await expect(page.locator('#d-note')).toHaveValue('Комментарий сохраняется');
  await expect(page.locator('#q-detail')).toContainText('EPSS 50%');
  await page.locator('#q-out .row-action').first().click();
  await expect(page.locator('#d-jira')).toBeDisabled();
  await page.locator('#q-out .row-action').nth(1).click();
  await expect.poll(() => page.evaluate(() => window.__enrich.length)).toBe(2);
  await page.locator('#d-note').fill('Другая группа');
  await page.evaluate(() => window.__enrich.shift()());
  await expect(page.locator('#d-note')).toHaveValue('Другая группа');
  await expect(page.locator('#d-jira')).toBeDisabled();
  await page.evaluate(() => window.__enrich.shift()());
  await expect(page.locator('#d-jira')).toBeEnabled();
  await expect(page.locator('#d-note')).toHaveValue('Другая группа');
});

test('Таблица 5000 строк: поиск после сортировки не переставляет строки в DOM', async ({ page }, testInfo) => {
  await open(page); await overview(page);
  await page.evaluate(() => {
    VR.drill = async ({ pdql }) => ({ pdql, items: Array.from({ length: 5000 }, (_, i) => ({ Name: i < 7 ? 'Целевая уязвимость' : `Прочая ${i}`, Score: i, St: 'new', Sev: 'high', Found: '2026-01-01' })) });
  });
  await page.locator('[data-drill="overdue"]').first().click();
  await expect(page.locator('#m-drill table tr')).toHaveCount(5001);
  const result = await page.evaluate(async () => {
    const root = document.getElementById('vr-root').shadowRoot;
    const table = root.querySelector('#m-drill table');
    const column = [...table.querySelectorAll('th')].find(th => th.textContent.includes('CVSS'));
    let start = performance.now(); column.click(); const sortMs = performance.now() - start;
    let changes = 0;
    const observer = new MutationObserver(records => { changes += records.length; });
    observer.observe(table.querySelector('tbody'), { childList: true });
    const input = root.querySelector('#m-drill .tfilter input');
    input.value = 'Целевая'; start = performance.now(); input.dispatchEvent(new Event('input')); const filterMs = performance.now() - start;
    await Promise.resolve(); observer.disconnect();
    const visible = [...table.querySelectorAll('tr:not(.hide)')].filter(r => r.querySelector('td'));
    return { sortMs, filterMs, changes, scores: visible.map(r => Number(r.children[2].textContent)) };
  });
  expect(result.changes).toBe(0);
  expect(result.scores).toEqual([0, 1, 2, 3, 4, 5, 6]);
  await testInfo.attach('timings', { body: JSON.stringify(result), contentType: 'application/json' });
});

test('Быстрый обзор запрашивает только активы и топ узлов, предыдущий отчёт доступен', async ({ page }) => {
  await open(page); await overview(page);
  await page.addScriptTag({ content: fs.readFileSync(new URL('../content/logic.js', import.meta.url), 'utf8') });
  await page.evaluate(() => {
    window.__quickQueries = [];
    VR.pdql = async (q, limit) => {
      window.__quickQueries.push([q, limit]);
      if (q.includes('group(Imp, Scan, Fresh')) return { records: [{ Imp: 'ND', Scan: 'Actual', Fresh: 'fresh', N: 2 }] };
      if (q.includes('sort(CV desc)')) return { records: [{ '@Host': 'test-host', CV: 84 }] };
      throw new Error('В быстром обзоре отправлен запрос вне покрытия и узлов');
    };
  });
  await page.locator('#m-deep').check();
  await page.locator('#m-quick').click();
  await expect(page.locator('#m-info')).toContainText('Покрытие активов и топ узлов загружены');
  await expect(page.locator('#m-info')).toContainText('предыдущий снимок');
  await expect(page.locator('#m-kpis [data-drill="noImportance"] .v')).toHaveText('2 / 2');
  await expect(page.locator('#m-hosts')).toContainText('test-host');
  await expect(page.getByRole('button', { name: /просрочено по SLA/ })).toHaveText(/—/);
  await expect(page.locator('#m-out .spin')).toHaveCount(0);
  await expect(page.locator('#m-history')).toHaveCount(0);
  await expect(page.locator('#r-csv')).toBeEnabled();
  expect(await page.evaluate(() => window.__quickQueries.length)).toBe(2);
});

test('Детальная выборка получает 50 строк с сервера до явной догрузки', async ({ page }) => {
  await open(page); await overview(page);
  await page.addScriptTag({ content: fs.readFileSync(new URL('../content/logic.js', import.meta.url), 'utf8') });
  await page.evaluate(() => {
    window.__drillQueries = [];
    VR.pdql = async (q, limit, offset) => {
      window.__drillQueries.push([q.match(/limit\((\d+)\)$/)?.[1], limit, offset]);
      return { records: Array.from({ length: Math.min(limit, 52 - offset) }, (_, i) => ({ Name: `Запись ${offset + i + 1}`, Score: 5, St: 'new', Sev: 'high' })) };
    };
  });
  await page.locator('[data-drill="overdue"]').first().click();
  await expect(page.locator('#m-drill table tr')).toHaveCount(51);
  expect(await page.evaluate(() => window.__drillQueries)).toEqual([['50', 50, 0]]);
  await page.locator('#m-drill input').fill('Запись 52');
  await page.locator('#m-drill [data-a=more]').click();
  await expect(page.locator('#m-drill table tr')).toHaveCount(53);
  await expect(page.locator('#m-drill table tr:not(.hide)').last()).toContainText('Запись 52');
  await expect(page.locator('#m-drill [data-a=more]')).toHaveCount(0);
  expect(await page.evaluate(() => window.__drillQueries)).toEqual([['50', 50, 0], ['100', 50, 50]]);
});

test('Патчи и очередь загружают 50 строк до явного расширения или операции', async ({ page }) => {
  await open(page);
  await page.evaluate(() => {
    const queue = VR.queue, queueDetail = VR.queueDetail, patches = VR.patches, patchDetail = VR.patchDetail;
    window.__detailPages = { queue: [], group: [], patches: [], patch: [], status: [] };
    const hostIds = ['2e5569fb-4940-0001-0000-0000000000e9'];
    VR.queue = async options => { window.__detailPages.queue.push([options.limit, options.priority]); return { ...await queue(options), hostIds }; };
    VR.queueDetail = async options => {
      window.__detailPages.group.push([options.limit, options.hostIds]);
      const d = await queueDetail(options);
      return { ...d, truncated: options.limit === 50, ids: options.limit === 50 ? ['preview'] : ['preview', 'complete'] };
    };
    VR.patches = async options => {
      window.__detailPages.patches.push([options.preview, options.priority]);
      return { ...await patches(options), preview: options.preview, limit: 50, hostIds };
    };
    VR.patchDetail = async options => {
      window.__detailPages.patch.push([options.limit, options.hostIds]);
      const d = await patchDetail(options);
      return { ...d, truncated: true };
    };
    VR.changeStatus = async ({ ids }) => { window.__detailPages.status.push(ids); return { total: ids.length, succeed: ids.length }; };
  });
  await page.locator('#tab-queue').click();
  const ids = ['2e5569fb-4940-0001-0000-0000000000e9'];
  await page.locator('#q-host-scope').selectOption('priority');
  await page.locator('#q-run').click();
  await page.locator('#q-out .row-action').first().click();
  await expect(page.locator('#q-sum')).toContainText('Выборка по активам с наибольшей интегральной уязвимостью (1)');
  await expect(page.locator('#q-detail')).toContainText('Предпросмотр по первым 50 строкам');
  expect(await page.evaluate(() => window.__detailPages.group)).toEqual([[50, ids]]);
  await page.locator('#q-host-scope').selectOption('all');
  page.once('dialog', async d => { expect(d.message()).toContain('2 экземпляров'); await d.accept(); });
  await page.locator('#d-apply').click();
  await expect(page.locator('#d-st')).toContainText('успешно 2 из 2');
  await page.locator('#tab-patches').click();
  await page.locator('#pt-run').click();
  await expect(page.locator('#pt-expanded')).toBeVisible();
  await page.locator('#pt-out .row-action').first().click();
  await expect(page.locator('#pt-detail')).toContainText('Предпросмотр');
  expect(await page.evaluate(() => window.__detailPages.patch)).toEqual([[50, ids]]);
  await page.locator('#pt-host-scope').selectOption('all');
  await page.locator('#pt-d-apply').click();
  await expect(page.locator('#pt-d-st')).toContainText('предела в 20 000 строк');
  expect(await page.evaluate(() => window.__detailPages)).toEqual({ queue: [[50, true]], group: [[50, ids], [20000, ids]], patches: [[true, true]], patch: [[50, ids], [20000, ids]], status: [['preview', 'complete']] });
});
