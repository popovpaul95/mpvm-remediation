// Все операции MaxPatrol/Jira заменены моками в tests/uitest/index.html.
// По умолчанию используются синтетические данные; см. раздел «Тесты» в README.
import { test, expect } from '@playwright/test';
import { createRequire } from 'node:module';
import fs from 'node:fs';
const require = createRequire(import.meta.url);
const axePath = require.resolve('axe-core/axe.min.js');

async function openWorkspace(page, theme = 'light') {
  await page.goto(`/tests/uitest/?theme=${theme}`);
  await page.locator('#vr-menu-item').click();
}
async function run(page, id) {
  await page.locator(`#${id}`).click();
  await expect(page.locator(`#${id}`)).toBeEnabled();
}
async function audit(page, selector = '#vr-root') {
  await page.addScriptTag({ path: axePath });
  const violations = await page.evaluate(async selector => {
    const result = await axe.run(selector ? document.querySelector(selector) : document, {
      runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21aa'] }
    });
    return result.violations.map(v => ({ id: v.id, targets: v.nodes.map(n => n.target) }));
  }, selector);
  expect(violations).toEqual([]);
}
async function noPageOverflow(page) {
  const dimensions = await page.locator('.body').evaluate(e => [e.clientWidth, e.scrollWidth]);
  expect(dimensions[1]).toBeLessThanOrEqual(dimensions[0]);
}

test.beforeEach(async ({ context }) => {
  // Защита от случайного обращения к реальному серверу из теста.
  await context.route('**/*', route => {
    const url = new URL(route.request().url());
    return url.hostname === '127.0.0.1' ? route.continue() : route.abort();
  });
});

test('Обзор после обновления расширения предлагает и выполняет перезагрузку вкладки', async ({ page }) => {
  await openWorkspace(page);
  await page.evaluate(() => {
    const metrics = VR.metrics, send = chrome.runtime.sendMessage;
    VR.metrics = async options => { await VR.ext('settings-get'); return metrics(options); };
    chrome.runtime.sendMessage = (message, reply) => {
      if (message.op === 'settings-get') throw new Error('Extension context invalidated.');
      return send(message, reply);
    };
  });
  await page.locator('#m-run').click();
  await expect(page.locator('#m-err')).toContainText('Вкладка потеряла связь с расширением Chrome');
  await expect(page.locator('#m-run')).toBeDisabled();
  const reload = page.getByRole('button', { name: 'Обновить вкладку', exact: true });
  await expect(reload).toBeVisible();
  await Promise.all([page.waitForEvent('framenavigated', frame => frame === page.mainFrame()), reload.click()]);
  await page.locator('#vr-menu-item').click();
  await run(page, 'm-run');
  await expect(page.locator('#m-kpis')).toBeVisible();
  await expect(page.locator('#m-err')).toBeEmpty();
});

test('Обзор показывает доступные показатели и тренды, пока SLA и внешние сигналы загружаются', async ({ page }) => {
  await openWorkspace(page);
  await page.addScriptTag({ content: fs.readFileSync(new URL('../content/logic.js', import.meta.url), 'utf8') });
  await page.evaluate(() => {
    let completeSignals, failSla;
    const sla = new Promise((_, reject) => { failSla = reject; });
    const signals = new Promise(resolve => { completeSignals = resolve; });
    window.__metricsTest = { completeSignals, failSla };
    const ext = VR.ext;
    VR.ext = (op, args) => op === 'enrich' ? signals : ext(op, args);
    VR.pdql = async q => {
      if (q.includes('group(St, T, E, D, P')) return { records: [{ St: 'new', T: true, N: 8 }] };
      if (q.includes('group(Imp, Scan, Fresh')) return { records: [{ Imp: 'ND', Scan: 'Actual', Fresh: 'fresh', N: 2 }, { Imp: 'H', Scan: 'Actual', Fresh: 'fresh', N: 3 }] };
      if (q.includes('sort(CV desc)')) return { records: [{ '@Host': 'mpvm-test-host', CV: 84 }] };
      if (q.includes('as CVE,')) return { records: [{ CVE: 'CVE-2025-1111', Hosts: 2, Score: 9, N: 3 }] };
      if (q.includes('as Over)')) return sla;
      return { records: [] };
    };
  });
  await page.locator('#m-run').click();
  await expect(page.locator('#m-kpis [data-drill="noImportance"] .v')).toHaveText('2 / 5');
  await expect(page.locator('#m-kpis [data-drill="open"] .v')).toHaveText('8');
  await expect(page.locator('#m-hosts')).toContainText('mpvm-test-host');
  const slaKpi = page.getByRole('button', { name: /просрочено по SLA/ });
  await expect(slaKpi).toContainText('—');
  await expect(slaKpi).toBeDisabled();
  await expect(page.locator('#m-sla')).toContainText('Загружаем данные по срокам');
  await expect(page.locator('#m-trend')).toContainText('CVE-2025-1111');
  await expect(page.locator('#m-trend-loading')).toBeVisible();
  await expect(page.locator('#m-json')).toBeDisabled();
  const trendSearch = page.locator('#m-trend .tfilter input');
  await trendSearch.fill('CVE-2025-1111');
  await page.evaluate(() => window.__metricsTest.completeSignals({ results: { 'CVE-2025-1111': { kev: true, epss: { epss: 0.39 } } } }));
  await expect(page.locator('#m-trend')).toContainText('EPSS 39%');
  await expect(trendSearch).toHaveValue('CVE-2025-1111');

  await page.evaluate(() => window.__metricsTest.failSla(new Error('Таймаут SLA')));
  await expect(page.locator('#m-run')).toBeEnabled();
  await expect(page.locator('#m-sla')).toContainText('Таймаут SLA');
  await expect(page.locator('#m-kpis [data-drill="noImportance"] .v')).toHaveText('2 / 5');
  await expect(slaKpi).toContainText('—');
  await expect(page.locator('#m-json')).toBeDisabled();
  await expect(page.locator('#r-csv')).toBeDisabled();
});

test('Обзор экспортирует предыдущий полный снимок при сбое нового расчёта', async ({ page }) => {
  await openWorkspace(page);
  await run(page, 'm-run');
  const previous = await page.locator('#m-kpis [data-drill="open"] .v').textContent();
  await page.evaluate(() => {
    VR.metrics = async ({ onProgress }) => {
      onProgress('base', { sla: { crit: 1, high: 7, med: 30, low: 90 }, generatedAt: '2026-01-02T00:00:00Z' });
      onProgress('statuses', [{ St: 'new', N: 15 }]);
      onProgress('slaRows', { error: 'Таймаут SLA' });
      await new Promise(resolve => { window.__finishMetrics = resolve; });
      throw new Error('Таймаут SLA');
    };
  });
  await page.locator('#m-run').click();
  await expect(page.locator('#m-kpis [data-drill="open"] .v')).toHaveText('15');
  expect(previous).not.toBe('15');
  await expect(page.locator('#m-info')).toContainText('Для экспорта доступен предыдущий снимок');
  await expect(page.locator('#m-json')).toBeEnabled();
  await expect(page.locator('#r-csv')).toBeEnabled();
  await page.locator('#m-kpis [data-drill="open"]').click();
  await expect(page.locator('#m-drill table')).toBeVisible();
  await page.evaluate(() => window.__finishMetrics());
  await expect(page.locator('#m-run')).toBeEnabled();
  await expect(page.locator('#m-info')).toContainText('Для экспорта доступен предыдущий снимок');
  const download = page.waitForEvent('download');
  await page.locator('#r-csv').click();
  const file = fs.readFileSync(await (await download).path(), 'utf8');
  expect(file).toContain('Для экспорта доступен предыдущий снимок');
  expect(file).not.toContain('Открытые уязвимости;');
});

test('Обзор сохраняет предыдущий снимок для экспорта при запоздалом ответе кэша', async ({ page }) => {
  await page.goto('/tests/uitest/');
  await expect(page.locator('#vr-menu-item')).toBeVisible();
  await page.evaluate(async () => {
    const snapshot = { ts: Date.now(), value: await VR.metrics() };
    const ext = VR.ext;
    VR.ext = (op, params) => op === 'cache-get'
      ? new Promise(resolve => { window.__finishSnapshot = () => resolve(snapshot); }) : ext(op, params);
    VR.metrics = async ({ onProgress }) => {
      onProgress('base', { sla: { crit: 1, high: 7, med: 30, low: 90 }, generatedAt: '2026-01-02T00:00:00Z' });
      onProgress('statuses', [{ St: 'new', N: 15 }]);
      throw new Error('Таймаут SLA');
    };
  });
  await page.locator('#vr-menu-item').click();
  await run(page, 'm-run');
  await expect(page.locator('#m-err')).toHaveText('Таймаут SLA');
  await expect(page.locator('#r-csv')).toBeDisabled();
  await page.evaluate(() => window.__finishSnapshot());
  await expect(page.locator('#m-info')).toContainText('Для экспорта доступен предыдущий снимок');
  await expect(page.locator('#m-kpis [data-drill="open"] .v')).toHaveText('15');
  await expect(page.locator('#r-csv')).toBeEnabled();
});

for (const path of ['/login', '/mc/dashboards/dashboard', '/mpx/ipd/dashboards']) {
  test(`Меню: ожидание оболочки без ложных предупреждений (${path})`, async ({ page }) => {
    const warnings = [];
    page.on('console', msg => { if (['warning', 'error'].includes(msg.type()) && msg.text().includes('[vr]')) warnings.push(msg.text()); });
    const setup = `
      history.replaceState({}, '', ${JSON.stringify(path)});
      window.__navMarkup = document.querySelector('nav').innerHTML;
      ${path.startsWith('/mpx') ? `document.querySelector('nav').innerHTML = '<a class="kbq-navbar-item"><span class="kbq-navbar-title">Все приложения</span></a><a class="kbq-navbar-item"><span class="kbq-navbar-title">Справочный портал</span></a>';` : ''}
      const load = VR.loadConfig;
      VR.loadConfig = () => load().then(c => { window.__configRead = true; return c; });
    `;
    await page.route('**/content/app.js?*', route => route.fulfill({ contentType: 'application/javascript', body: setup + fs.readFileSync(new URL('../content/app.js', import.meta.url), 'utf8') }));
    await page.goto('/tests/uitest/');
    await expect.poll(() => page.evaluate(() => window.__configRead)).toBe(true);
    await expect(page.locator('#vr-menu-item')).toHaveCount(0);
    expect(warnings).toEqual([]);
    await page.evaluate(() => {
      history.replaceState({}, '', '/mpx/ipd/dashboards');
      document.querySelector('nav').innerHTML = window.__navMarkup;
    });
    await expect(page.locator('#vr-menu-item')).toHaveCount(1);
    await page.locator('#vr-menu-item').click();
    await expect(page.locator('#m-run')).toBeVisible();
    expect(warnings).toEqual([]);
  });
}

for (const theme of ['light', 'dark']) {
  test(`Все разделы: тема ${theme}, доступность и адаптивность`, async ({ page }) => {
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await openWorkspace(page, theme);
    await expect(page.locator('#m-out .empty-state')).toBeVisible();
    const tabs = [
      ['overview', 'm-run', '#m-out .kpi'], ['queue', 'q-run', '#q-out table'],
      ['patches', 'pt-run', '#pt-out table'],
      ['assets', 'a-run', '#a-out table'], ['excl', 'x-run', '#x-out table'],
      ['proj', 'p-run', '#p-out table'], ['cw', 'w-images', '#w-out table'],
      ['inv', null, '#i-rules .grp'], ['cve', 'c-run', '#c-out .cve'], ['settings', null, '#s-save']
    ];
    for (const [name, action, ready] of tabs) {
      await test.step(name, async () => {
        await page.locator(`#tab-${name}`).click();
        if (action) await run(page, action);
        await expect(page.locator(ready).first()).toBeVisible();
        await audit(page);
        await noPageOverflow(page);
      });
    }
    await page.locator('#tab-queue').click();
    await page.locator('#q-out .row-action').first().click();
    await expect(page.locator('#d-apply')).toBeVisible();
    await audit(page);
    await page.locator('#tab-proj').click();
    await page.locator('#p-out .row-action').first().click();
    await expect(page.locator('#p-drill table')).toBeVisible();
    await audit(page);
    await page.locator('#tab-patches').click();
    await page.locator('#pt-out .row-action').first().click();
    await expect(page.locator('#pt-d-apply')).toBeVisible();
    await audit(page);
    await page.getByLabel('Новый статус', { exact: true }).selectOption('SwitchToAwaitingFixStateCommand');
    await expect(page.getByLabel('Исправить до', { exact: true })).toBeVisible();
    await audit(page);
    await page.locator('#tab-cve').click();
    await page.locator('.mp-pick').first().selectOption({ index: 1 });
    await expect(page.locator('.mp-jira').first()).toBeVisible();
    await audit(page);
    for (const width of [1280, 1024, 768]) {
      await page.setViewportSize({ width, height: 900 });
      for (const name of ['overview', 'queue', 'patches', 'settings', 'inv', 'cve']) {
        await page.locator(`#tab-${name}`).click();
        await noPageOverflow(page);
      }
    }
    expect(errors).toEqual([]);
  });
}

test('Клавиатура, фильтры, экспорт, сохранение снимка при ошибке', async ({ page }) => {
  await openWorkspace(page);
  await page.locator('#tab-overview').focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.locator('#tab-queue')).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('End');
  await expect(page.locator('#tab-settings')).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('Home');
  await expect(page.locator('#tab-overview')).toHaveAttribute('aria-selected', 'true');
  await run(page, 'm-run');
  await page.locator('#m-out [data-drill="overdue"]').focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#m-drill table')).toBeVisible();
  await page.locator('#m-drill .x').click();
  await page.locator('#tab-queue').click();
  await run(page, 'q-run');
  const rows = page.locator('#q-out tr.hasf');
  const count = await rows.count();
  expect(count).toBeGreaterThan(0);
  const search = page.locator('#q-out .tfilter input');
  await search.fill('NO_SUCH_PRODUCT_93847');
  await expect(page.locator('#q-out .table-empty')).toBeVisible();
  await search.fill('');
  await expect(page.locator('#q-out .table-empty')).toBeHidden();
  const header = page.locator('#q-out th').nth(2);
  await header.focus();
  await page.keyboard.press('Enter');
  await expect(header).toHaveAttribute('aria-sort', 'ascending');
  await page.keyboard.press('Enter');
  await expect(header).toHaveAttribute('aria-sort', 'descending');
  const filter = page.locator('#q-out th .vf').first();
  await filter.click();
  const rect = await page.locator('.vf-pop').boundingBox();
  const workspace = await page.locator('#vr-root').boundingBox();
  expect(rect.x).toBeGreaterThanOrEqual(workspace.x);
  expect(rect.x + rect.width).toBeLessThanOrEqual(1600);
  expect(rect.y + rect.height).toBeLessThanOrEqual(1100);
  await page.locator('.vf-pop [data-a=none]').click();
  await page.locator('.vf-pop [data-a=ok]').click();
  await expect(page.locator('#q-out tr.hasf:not(.hide)')).toHaveCount(0);
  await expect(page.locator('#q-out .vf-chips')).toContainText('Нет значений');
  await filter.click();
  await expect(page.locator('.vf-pop input[type=checkbox]:checked')).toHaveCount(0);
  await page.keyboard.press('Escape');
  await expect(filter).toBeFocused();
  await page.locator('#q-out .vf-chips .clr').click();
  await expect(page.locator('#q-out tr.hasf:not(.hide)')).toHaveCount(count);
  await page.locator('#q-out .row-action').first().focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#d-apply')).toBeVisible();
  await page.locator('#tab-overview').click();
  const downloadPromise = page.waitForEvent('download');
  await page.locator('#r-html').click();
  const download = await downloadPromise;
  const html = fs.readFileSync(await download.path(), 'utf8');
  expect(html).toContain('<table>');
  expect(html).toContain('Отчет по процессу управления уязвимостями');
  await page.locator('#close').click();
  await expect(page.locator('#vr-menu-item')).toBeFocused();
  await page.locator('#vr-menu-item').click();
  await expect(page.locator('#m-out .kpi')).toHaveCount(12);
  await page.locator('#tab-settings').click();
  await page.locator('#s-save').click();
  await expect(page.locator('#s-info')).toHaveText('сохранено');
  await page.locator('#tab-overview').click();
  await page.evaluate(() => { window.VR.metrics = async () => { throw new Error('Сервер недоступен. Повторите запрос.'); }; });
  await run(page, 'm-run');
  await expect(page.locator('#m-err')).toContainText('Сервер недоступен');
  await expect(page.locator('#m-out .kpi')).toHaveCount(12);
});

test('Popup: несколько серверов, миграция старых настроек, валидация, черновик, темы', async ({ page }) => {
  await page.addInitScript(() => {
    // Хранилище переживает перезагрузку окна (как настоящее chrome.storage): держим его в sessionStorage
    const store = name => ({ read: () => JSON.parse(sessionStorage.getItem(name) || 'null'), write: v => sessionStorage.setItem(name, JSON.stringify(v)) });
    const S = store('sync'), L = store('local');
    if (!S.read()) S.write({ host: 'legacy.example', port: '', token: 'legacy-token' });
    if (!L.read()) L.write({});
    Object.defineProperty(window, '__sync', { get: () => S.read() });
    window.chrome = {
      storage: {
        sync: { get: (keys, cb) => cb(S.read()), set: (data, cb) => { S.write({ ...S.read(), ...data }); cb?.(); }, remove: (keys, cb) => { const v = S.read(); keys.forEach(k => delete v[k]); S.write(v); cb?.(); } },
        local: { get: (keys, cb) => cb(L.read()), set: data => L.write({ ...L.read(), ...data }), remove: key => { const v = L.read(); delete v[key]; L.write(v); } }
      }, tabs: { query: (q, cb) => cb(q.active ? [{ url: 'https://second.example/#/assets' }] : []) }, runtime: {}
    };
    window.fetch = async url => ({ ok: true, status: 200, json: async () => ({ productVersion: url.includes('second.example') ? '27.6 (мок)' : '28.0 (мок)' }) });
  });
  await page.goto('/popup.html');
  await audit(page, null);
  // Старые ключи host/token показаны как единственный сервер, кнопки удаления у единственного нет
  await expect(page.locator('.srv')).toHaveCount(1);
  await expect(page.locator('#host-0')).toHaveValue('legacy.example');
  await expect(page.locator('#token-0')).toHaveValue('legacy-token');
  await expect(page.locator('#del-0')).toBeHidden();
  // Второй сервер: валидация пустых полей, порта и дубликата адреса
  await page.locator('#add').click();
  await expect(page.locator('.srv')).toHaveCount(2);
  await expect(page.locator('#host-1')).toBeFocused();
  await page.locator('#save').click();
  await expect(page.locator('#host-1')).toHaveAttribute('aria-invalid', 'true');
  await expect(page.locator('#st')).toContainText('Сервер 2');
  await page.locator('#host-1').fill('https://Legacy.example/');
  await page.locator('#token-1').fill('t2');
  await page.locator('#save').click();
  await expect(page.locator('#st')).toContainText('уже есть в списке');
  await page.locator('#host-1').fill('second.example');
  await expect(page.locator('.srv').nth(1).locator('.srv-badge')).toBeVisible();
  await page.locator('#port-1').fill('99999');
  await page.locator('#save').click();
  await expect(page.locator('#port-1')).toBeFocused();
  await page.locator('#port-1').fill('');
  await page.locator('#save').click();
  await expect(page.locator('#st')).toHaveClass('st ok');
  await expect(page.locator('#st')).toContainText('2 сервера');
  // В хранилище массив servers без старых ключей
  expect(await page.evaluate(() => window.__sync)).toEqual({ servers: [{ host: 'legacy.example', port: '', token: 'legacy-token' }, { host: 'second.example', port: '', token: 't2' }] });
  // Проверка подключения конкретного сервера
  await page.locator('#test-1').click();
  await expect(page.locator('.srv').nth(1).locator('.srv-st')).toContainText('27.6');
  await expect(page.locator('.srv').nth(0).locator('.srv-st')).toBeEmpty();
  // Черновик: несохраненный третий сервер восстанавливается после закрытия окна
  await page.locator('#add').click();
  await page.locator('#host-2').fill('draft.example');
  await page.waitForTimeout(300);
  await page.reload();
  await expect(page.locator('.srv')).toHaveCount(3);
  await expect(page.locator('#host-2')).toHaveValue('draft.example');
  await expect(page.locator('#st')).toContainText('Восстановлен');
  // Удаление сервера
  await page.locator('#del-2').click();
  await expect(page.locator('.srv')).toHaveCount(2);
  await page.locator('#save').click();
  expect(await page.evaluate(() => window.__sync.servers.length)).toBe(2);
  await page.screenshot({ path: 'tests/out/popup-servers.png', fullPage: true });
  await page.emulateMedia({ colorScheme: 'dark' });
  await expect(page.locator('html')).toHaveClass('kbq-dark');
  await audit(page, null);
});

test('Внешний контекст штатной карточки: CVE из CISA KEV', async ({ page }) => {
  await page.goto('/tests/uitest/?theme=light');
  await page.locator('#vr-menu-item').waitFor();
  await page.evaluate(() => {
    document.querySelector('main').innerHTML = '<div class="vulner__primary-info"><h1 class="vulner__title">CVE-2021-44228</h1><section class="vulner-info-section"><h2 class="vulner-info-section__title">Описание</h2><p>Тестовая карточка уязвимости</p></section><section class="vulner-info-section"><h2 class="vulner-info-section__title">Ссылки</h2><p>Источники</p></section></div>';
    chrome.runtime.getURL = path => '/' + path;
  });
  await page.addScriptTag({ url: '/content/cards.js' });
  await page.locator('.vr-cb [data-act=enrich]').click();
  await expect(page.locator('.vr-cb [data-role=out]')).toContainText('CISA KEV');
  await expect(page.locator('.vr-cb .vr-err')).toHaveCount(0);
  await expect(page.locator('.vr-cb .kev')).toHaveAttribute('href', /CVE-2021-44228/);
});

test('Опасные действия: отмена ничего не отправляет, подтверждение отправляет один раз', async ({ page }) => {
  await openWorkspace(page);
  await page.evaluate(() => {
    window.__calls = { status: [], tags: [], jira: [] };
    const s = window.VR.changeStatus; window.VR.changeStatus = async a => { window.__calls.status.push({ command: a.command, n: a.ids.length }); await new Promise(r => setTimeout(r, 400)); return s(a); };
    const t = window.VR.tagInstances; window.VR.tagInstances = async (ids, tag) => { window.__calls.tags.push({ n: ids.length, tag }); return t(ids, tag); };
    const x = window.VR.ext; window.VR.ext = async (op, p) => { if (op === 'jira-create') window.__calls.jira.push(p); return x(op, p); };
  });
  await page.locator('#tab-queue').click();
  await run(page, 'q-run');
  await page.locator('#q-out .row-action').first().click();
  await expect(page.locator('#d-apply')).toBeVisible();
  page.once('dialog', d => d.dismiss());
  await page.locator('#d-apply').click();
  await page.waitForTimeout(300);
  expect(await page.evaluate(() => window.__calls.status.length)).toBe(0);
  await page.locator('#d-cmd').selectOption('SwitchToInProgressStateCommand');
  page.once('dialog', d => d.accept());
  await page.locator('#d-apply').click();
  await expect(page.locator('#d-apply')).toBeDisabled();
  await page.locator('#d-apply').click({ force: true, timeout: 500 }).catch(() => {});
  await expect(page.locator('#d-st')).toContainText('готово');
  const calls = await page.evaluate(() => window.__calls.status);
  expect(calls).toHaveLength(1);
  expect(calls[0].command).toBe('SwitchToInProgressStateCommand');
  expect(calls[0].n).toBeGreaterThan(0);
  page.once('dialog', d => d.dismiss());
  await page.locator('#d-proj').click();
  await page.waitForTimeout(300);
  expect(await page.evaluate(() => window.__calls.tags.length)).toBe(0);
  page.once('dialog', d => d.accept('test-proj'));
  await page.locator('#d-proj').click();
  await expect(page.locator('#d-proj-st')).toContainText('proj:test-proj');
  const tags = await page.evaluate(() => window.__calls.tags);
  expect(tags).toHaveLength(1);
  expect(tags[0].tag).toBe('proj:test-proj');
});

test('CVE-контекст: экземпляры из MaxPatrol, выбор актива, задача Jira на экземпляр', async ({ page }) => {
  await openWorkspace(page);
  await page.evaluate(() => { window.__jira = []; window.__created = []; window.__status = []; const t = window.VR.tagInstances; window.VR.tagInstances = async (ids, tag) => { window.__jira.push({ ids, tag }); return t(ids, tag); }; const x = window.VR.ext; window.VR.ext = async (op, p) => { if (op === 'jira-create') window.__created.push(p); return x(op, p); }; const s = window.VR.changeStatus; window.VR.changeStatus = async a => { window.__status.push(a); return window.__statusReply || s(a); }; });
  await page.locator('#tab-cve').click();
  await page.locator('#c-cves').fill('CVE-2025-49723');
  await run(page, 'c-run');
  const mp = page.locator('#c-out .cve[data-cve="CVE-2025-49723"] .mp');
  await expect(mp.locator('.mp-summary')).toContainText('экземпляров на 2 узлах');
  await expect(mp.locator('.mp-summary b').first()).toHaveText('2');
  await expect(mp.locator('.mp-jira')).toHaveCount(0);
  await mp.locator('.mp-pick').selectOption({ index: 1 });
  await expect(mp).toContainText('Целевая версия');
  await expect(mp).toContainText('не ниже 10.0.20348.3932');
  await expect(mp).toContainText('рекомендуется 10.0.20348.5622');
  await expect(mp).toContainText('KB5122882');
  await expect(mp).toContainText('BDU:2025-08330');
  await expect(mp).toContainText('Версия ядра 10.0.20348.3207');
  page.once('dialog', d => d.dismiss());
  await mp.locator('.mp-jira').click();
  await page.waitForTimeout(300);
  expect(await page.evaluate(() => window.__jira.length)).toBe(0);
  page.once('dialog', d => d.accept());
  await mp.locator('.mp-jira').click();
  await expect(mp.locator('[data-role=mp-jira-st]')).toContainText('создана');
  await expect(mp.locator('[data-role=mp-jira-st]')).toContainText('jira:VM-101');
  const calls = await page.evaluate(() => window.__jira);
  expect(calls).toHaveLength(1);
  expect(calls[0].ids).toEqual(['1e5566a8e0c000010000000000000012_1e5566a8e0c000010000000000000012_1e1e0794348140010000000000052b21']);
  // содержимое задачи, а не только факт вызова
  const created = await page.evaluate(() => window.__created);
  expect(created).toHaveLength(1);
  expect(created[0].summary).toContain('Устранить CVE-2025-49723 на kuopzhfvwq.rf.plat.form: установить Накопительное обновление KB5122882');
  expect(created[0].summary).toContain('не ниже 10.0.20348.3932, рекомендуется 10.0.20348.5622');
  expect(created[0].labels).toEqual(['mpvm-remediation', 'mpvm-instance', 'mpvm-microsoft-windows']);
  expect(created[0].ids).toEqual(calls[0].ids);
  expect(created[0].dueDate).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  // повторный клик не создает дубликат (D22)
  await expect(mp.locator('.mp-jira')).toBeDisabled();
  await expect(mp.locator('.mp-jira')).toHaveText('Задача создана');
  // «В работу»: отмена ничего не шлет; отказ сервера не меняет статус (D19)
  page.once('dialog', d => d.dismiss());
  await mp.locator('.mp-work').click();
  await page.waitForTimeout(200);
  expect(await page.evaluate(() => window.__status.length)).toBe(0);
  await page.evaluate(() => { window.__statusReply = { done: true, total: 1, succeed: 0, failed: 1, count: 1 }; });
  page.once('dialog', d => d.accept());
  await mp.locator('.mp-work').click();
  await expect(mp.locator('[data-role=mp-jira-st]')).toContainText('статус не изменен');
  await expect(mp.locator('.mp-work')).toBeEnabled();
  expect(await page.evaluate(() => window.__status.length)).toBe(1);
  await page.evaluate(() => { window.__statusReply = { done: true, total: 1, succeed: 1, failed: 0, count: 1 }; });
  page.once('dialog', d => d.accept());
  await mp.locator('.mp-work').click();
  await expect(mp.locator('[data-role=mp-jira-st]')).toContainText('статус изменен');
  await expect(mp.locator('.mp-work')).toBeDisabled();
  // «PoC на GitHub?» не теряет блок MaxPatrol, приоритет и обработчики
  await page.locator('#c-out .cve[data-cve="CVE-2025-49723"] .gh').click();
  await expect(page.locator('#c-out .cve[data-cve="CVE-2025-49723"]')).toContainText('GitHub:');
  await expect(mp).toContainText('Целевая версия');
  await expect(page.locator('#c-out .cve[data-cve="CVE-2025-49723"] .hd .badge')).toHaveCount(1);
  await expect(mp.locator('.mp-jira')).toHaveCount(1);
  await page.waitForTimeout(500); // мок хранилища пишет снимок с задержкой
  await page.reload();
  await page.locator('#vr-menu-item').click();
  await page.locator('#tab-cve').click();
  await expect(page.locator('#c-out .cve[data-cve="CVE-2025-49723"] .mp')).toContainText('Целевая версия');
  await expect(page.locator('#c-out .cve[data-cve="CVE-2025-49723"]')).toContainText('GitHub:');
  // без экземпляров MP VM: блока нет, обогащение быстрее
  await expect(page.locator('#c-cves')).toHaveValue('CVE-2025-49723');
  await page.locator('#c-skipmp').check();
  await run(page, 'c-run');
  await expect(page.locator('#c-out .cve[data-cve="CVE-2025-49723"] .mp')).toBeEmpty();
});

test('Патчи: список со ссылками, детали с узлами и CVE, задача Jira и смена статуса с подтверждением', async ({ page }) => {
  await openWorkspace(page);
  await page.evaluate(() => { window.__calls = { status: [], tags: [], jira: [] }; const s = window.VR.changeStatus; window.VR.changeStatus = async a => { window.__calls.status.push({ command: a.command, n: a.ids.length }); return s(a); }; const t = window.VR.tagInstances; window.VR.tagInstances = async (ids, tag) => { window.__calls.tags.push({ n: ids.length, tag }); return t(ids, tag); }; const x = window.VR.ext; window.VR.ext = async (op, p) => { if (op === 'jira-create') window.__calls.jira.push(p); return x(op, p); }; });
  await page.locator('#tab-patches').click();
  await expect(page.locator('#pt-sum .empty-state')).toBeVisible();
  await run(page, 'pt-run');
  await expect(page.locator('#pt-sum .kpi')).toHaveCount(4);
  await expect(page.locator('#pt-sum')).toContainText('300 000');
  const rows = page.locator('#pt-out tr.click');
  await expect(rows).toHaveCount(3);
  await expect(rows.first()).toContainText('KB5122876');
  await expect(rows.first().locator('a.lnk')).toHaveAttribute('href', /KB5122876/);
  await expect(page.locator('#pt-out table tr').last()).toContainText('ссылка не указаны');
  await rows.first().locator('.row-action').click();
  await expect(page.locator('#pt-detail .detail-facts')).toContainText('Экземпляров: 3');
  await expect(page.locator('#pt-detail table')).toHaveCount(2);
  await expect(page.locator('#pt-detail')).toContainText('CVE-2025-49723');
  await expect(page.locator('#pt-detail a[href*="pdqlQuery"]')).toHaveCount(1);
  page.once('dialog', d => d.dismiss());
  await page.locator('#pt-d-jira').click();
  await page.waitForTimeout(300);
  expect(await page.evaluate(() => window.__calls.tags.length)).toBe(0);
  page.once('dialog', d => d.accept());
  await page.locator('#pt-d-jira').click();
  await expect(page.locator('#pt-d-jira-st')).toContainText('VM-101');
  expect(await page.evaluate(() => window.__calls.tags)).toEqual([{ n: 3, tag: 'jira:VM-101' }]);
  const created = await page.evaluate(() => window.__calls.jira);
  expect(created).toHaveLength(1);
  expect(created[0].summary).toBe('Установить Накопительное обновление KB5122876 на 3 узлах: закрывает 3 уязвимостей (2 CVE) [KEV]');
  expect(created[0].labels).toEqual(['mpvm-remediation', 'mpvm-patch', 'mpvm-kb5122876']);
  expect(created[0].ids).toHaveLength(3);
  expect(created[0].csv).toContain('KB5122876');
  await expect(page.locator('#pt-d-jira')).toBeDisabled();
  page.once('dialog', d => d.accept());
  await page.locator('#pt-d-apply').click();
  await expect(page.locator('#pt-d-st')).toContainText('готово');
  expect(await page.evaluate(() => window.__calls.status)).toEqual([{ command: 'SwitchToInProgressStateCommand', n: 3 }]);
  await page.locator('#tab-patches').click();
  const downloadPromise = page.waitForEvent('download');
  await page.locator('#r-csv').click();
  const dl = await downloadPromise;
  expect(fs.readFileSync(await dl.path(), 'utf8')).toContain('KB5122876');
});


test('Патчи: сортировка без ссылки, поиск, клавиатура и возврат к выбранной строке', async ({ page }) => {
  await openWorkspace(page);
  await page.locator('#tab-patches').click();
  await run(page, 'pt-run');
  const table = page.locator('#pt-out table');
  await expect(table).not.toContainText('undefined');
  const header = table.locator('th').nth(3);
  await header.focus(); await page.keyboard.press('Enter');
  await expect(table.locator('tr.hasf').first()).toContainText('libcurl4');
  await expect(table.locator('tr.hasf').last()).toContainText('ссылка не указаны');
  await page.keyboard.press('Enter');
  await expect(table.locator('tr.hasf').first()).toContainText('ссылка не указаны');
  await page.locator('#pt-out .tfilter input').fill('5122882');
  await expect(table.locator('tr.hasf:not(.hide)')).toHaveCount(1);
  const patch = table.locator('tr:not(.hide) .row-action');
  await patch.focus(); await page.keyboard.press('Enter');
  await expect(page.locator('#pt-d-title')).toBeFocused();
  await expect(patch).toHaveAttribute('aria-expanded', 'true');
  await expect(page.locator('#pt-d-date')).toBeHidden();
  await page.locator('#pt-d-cmd').selectOption('SwitchToAwaitingFixStateCommand');
  await expect(page.locator('#pt-d-date')).toBeVisible();
  await page.locator('#pt-d-cmd').selectOption('SwitchToNewStateCommand');
  await expect(page.locator('#pt-d-date')).toBeHidden();
  await page.locator('#pt-d-close').click();
  await expect(page.locator('#pt-detail')).toBeHidden();
  await expect(patch).toBeFocused();
  await expect(patch).toHaveAttribute('aria-expanded', 'false');
});

test('Патчи: актуальный выбор при задержке ответа, ошибка с повтором и пустой список', async ({ page }) => {
  await openWorkspace(page);
  await page.locator('#tab-patches').click();
  await run(page, 'pt-run');
  await page.evaluate(() => {
    const original = VR.patchDetail;
    window.__patchRequests = [];
    window.__finishPatch = async name => {
      const request = window.__patchRequests.find(r => r.name === name);
      request.resolve(await original({ patch: name }));
    };
    VR.patchDetail = ({ patch }) => new Promise(resolve => window.__patchRequests.push({ name: patch, resolve }));
  });
  const rows = page.locator('#pt-out tr.click');
  const firstName = await rows.nth(0).getAttribute('data-patch');
  const secondName = await rows.nth(1).getAttribute('data-patch');
  await rows.nth(0).locator('.row-action').click();
  await rows.nth(1).locator('.row-action').click();
  await page.evaluate(name => window.__finishPatch(name), secondName);
  await expect(page.locator('#pt-d-title')).toContainText(secondName);
  await page.evaluate(name => window.__finishPatch(name), firstName);
  await expect(page.locator('#pt-d-title')).toContainText(secondName);
  await expect(rows.nth(1)).toHaveClass(/sel/);
  await page.evaluate(() => { VR.patchDetail = async () => { throw new Error('Сервер недоступен'); }; });
  await rows.nth(0).locator('.row-action').click();
  await expect(page.locator('#pt-detail [role=alert]')).toContainText('Сервер недоступен');
  await page.evaluate(() => { VR.patchDetail = async ({ patch }) => ({ patch, rows: 0, ids: [], hosts: [], cves: [], vulns: [], pdql: '' }); });
  await page.locator('#pt-retry').click();
  await expect(page.locator('#pt-d-title')).toContainText(firstName);
  await expect(page.locator('#pt-detail .table-empty')).toHaveCount(2);
  await page.evaluate(() => { VR.patches = async () => ({ patches: [], noLink: null, total: { patches: 0, vulns: 0, hosts: 0, noLinkVulns: 0, noLinkHosts: 0 }, pdql: '' }); });
  await run(page, 'pt-run');
  await expect(page.locator('#pt-detail')).toBeHidden();
  await expect(page.locator('#pt-out .table-empty')).toBeVisible();
  await expect(page.locator('#pt-sum .inline-notice')).toHaveCount(0);
  await audit(page);
});

test('Экземпляр CVE: доступная загрузка, ошибка и сохранение фокуса при повторном выборе', async ({ page }) => {
  await openWorkspace(page);
  await page.locator('#tab-cve').click();
  await page.locator('#c-cves').fill('CVE-2025-49723');
  await run(page, 'c-run');
  await page.evaluate(() => {
    const original = VR.instanceDetailContext;
    window.__instanceRequests = [];
    VR.instanceDetailContext = item => new Promise((resolve, reject) => window.__instanceRequests.push({ item, resolve, reject }));
    window.__finishInstance = async () => {
      const request = window.__instanceRequests.at(-1); request.resolve(await original(request.item));
    };
  });
  const picker = page.locator('.mp-pick');
  await picker.focus(); await picker.selectOption({ index: 1 });
  await expect(picker).toBeDisabled();
  await expect(page.locator('[data-role=mp-st]')).toContainText('Загружаем');
  await expect(page.locator('.mp-jira')).toHaveCount(0);
  await page.evaluate(() => window.__instanceRequests.at(-1).reject(new Error('Ошибка соединения')));
  await expect(picker).toBeEnabled(); await expect(picker).toBeFocused();
  await expect(page.locator('[data-role=mp-st]')).toContainText('Ошибка соединения');
  await picker.selectOption({ index: 2 });
  await page.evaluate(() => window.__finishInstance());
  await expect(page.locator('.mp-section').first()).toContainText('second.host');
  await expect(picker).toBeFocused();
  await expect(page.locator('.mp-jira')).toHaveCount(1);
  await audit(page);
});


test('Патчи: закрытие панели во время операции не обновляет другой патч', async ({ page }) => {
  const errors = []; page.on('pageerror', e => errors.push(e.message));
  await openWorkspace(page);
  await page.locator('#tab-patches').click(); await run(page, 'pt-run');
  await page.locator('#pt-out .row-action').first().click();
  await expect(page.locator('#pt-d-apply')).toBeVisible();
  await page.evaluate(() => { VR.changeStatus = () => new Promise(resolve => { window.__completeStatus = resolve; }); });
  page.once('dialog', d => d.accept());
  await page.locator('#pt-d-apply').click();
  await expect(page.locator('#pt-d-apply')).toBeDisabled();
  await page.locator('#pt-d-close').click();
  await page.locator('#pt-out .row-action').nth(1).click();
  await expect(page.locator('#pt-d-title')).toContainText('KB5122882');
  await page.evaluate(() => window.__completeStatus({ done: true, total: 3, succeed: 3 }));
  await expect(page.locator('#pt-d-st')).toBeEmpty();
  await expect(page.locator('#pt-d-apply')).toBeEnabled();
  expect(errors).toEqual([]);
});

test('Штатная карточка экземпляра: кнопка Jira читает экземпляр из адреса в момент клика (D20)', async ({ page }) => {
  const A = '1e5566a8e0c000010000000000000012_1e5566a8e0c000010000000000000012_1e1e0794348140010000000000052b21';
  const B = A.replace(/12_/g, '13_');
  await page.goto('/tests/uitest/?theme=light&vulnerabilityId=1e1e0794-3481-4001-0000-000000052b21&vulnerabilityInstanceId=' + A);
  await page.locator('#vr-menu-item').waitFor();
  await page.evaluate(() => {
    document.querySelector('main').innerHTML = '<div class="vulner__primary-info"><h1 class="vulner__title">CVE-2025-49723</h1><section class="vulner-info-section"><h2 class="vulner-info-section__title">Описание</h2><p>Карточка экземпляра</p></section><section class="vulner-info-section"><h2 class="vulner-info-section__title">Ссылки</h2><p>Источники</p></section></div>';
    chrome.runtime.getURL = path => '/' + path;
    window.__created = []; window.__tags = [];
    const x = window.VR.ext; window.VR.ext = async (op, p) => { if (op === 'jira-create') window.__created.push(p); return x(op, p); };
    const t = window.VR.tagInstances; window.VR.tagInstances = async (ids, tag) => { window.__tags.push({ ids, tag }); return t(ids, tag); };
  });
  await page.addScriptTag({ url: '/content/cards.js' });
  const btn = page.locator('.vr-cb [data-act=jira-inst]');
  await expect(btn).toHaveCount(1);
  page.once('dialog', d => d.dismiss());
  await btn.click();
  await expect(btn).toBeEnabled();
  expect(await page.evaluate(() => window.__created.length)).toBe(0);
  // переход внутри интерфейса к другому экземпляру: блок не пересоздается, идентификатор берется из адреса при клике
  await page.evaluate(b => history.pushState({}, '', '?theme=light&vulnerabilityId=1e1e0794-3481-4001-0000-000000052b21&vulnerabilityInstanceId=' + b), B);
  page.once('dialog', d => d.accept());
  await btn.click();
  await expect(page.locator('.vr-cb [data-role=st]')).toContainText('VM-101');
  const created = await page.evaluate(() => window.__created);
  expect(created).toHaveLength(1);
  expect(created[0].ids).toEqual([B]);
  expect(await page.evaluate(() => window.__tags)).toEqual([{ ids: [B], tag: 'jira:VM-101' }]);
  await expect(btn).toBeDisabled();
});

test('Интерфейс 27.x: пункт в горизонтальном меню, область под шапкой, инвентаризация недоступна, hash-маршруты', async ({ page }) => {
  await page.goto('/tests/uitest/?ui=legacy&theme=light#/assets?viewMode=list&assetId=a-1&tabName=summary');
  // Пункт «Устранение» вставлен в shadow DOM меню сразу после «Активы»
  const item = page.locator('ipn-navbar #vr-menu-item');
  await expect(item).toHaveText(/Устранение/);
  // Пункт стоит в собственной секции меню сразу после секции «Активы» (внутри одной секции пункты встают столбиком)
  expect(await item.evaluate(el => [el.parentElement.tagName, el.parentElement.children.length, el.parentElement.previousElementSibling?.textContent.trim()])).toEqual(['IPN-NAVBAR-SECTION', 1, 'Активы']);
  const rows = await page.locator('ipn-navbar a.mc-navbar-item').evaluateAll(els => new Set(els.map(e => Math.round(e.getBoundingClientRect().top))).size);
  expect(rows).toBe(1);
  await item.click();
  await expect(page.locator('#vr-root')).toBeVisible();
  // Область занимает всю ширину под меню высотой 48 px
  const box = await page.locator('#vr-root').evaluate(el => { const r = el.getBoundingClientRect(); return [Math.round(r.top), Math.round(r.left)]; });
  expect(box).toEqual([48, 0]);
  await expect(item).toHaveClass(/mc-active/);
  await expect(page.locator('ipn-navbar a.mc-navbar-item', { hasText: 'Активы' })).not.toHaveClass(/mc-active/);
  await expect(page.locator('#sub')).toHaveText(/27\.6\.33103/);
  // Инвентаризация: вместо правил объяснение, что теги активов появились в 28.0
  await page.locator('.tabs button[data-t="inv"]').click();
  await expect(page.locator('#i-legacy')).toBeVisible();
  await expect(page.locator('#i-legacy')).toContainText('27.6.33103');
  await expect(page.locator('#i-main')).toBeHidden();
  // Выборка по показателю: ссылка в список активов с hash-маршрутом, queryId «Все активы» и select
  await page.locator('.tabs button[data-t="overview"]').click();
  await run(page, 'm-run');
  await page.locator('#m-out [data-drill="overdue"]').click();
  const link = page.locator('#m-drill a.btn', { hasText: 'Открыть в MaxPatrol' });
  await expect(link).toBeVisible();
  const href = await link.getAttribute('href');
  expect(href).toMatch(/\/#\/assets\?groupId=00000000-0000-0000-0000-000000000002&queryId=q-all&pdqlQuery=/);
  expect(decodeURIComponent(href)).toMatch(/select\(/);
  await expect(page.locator('#m-drill a.lnk[href*="vulnerability-passport"]').first()).toHaveAttribute('href', /\/#\/assets\/vulnerability-passport\?vulnerabilityId=/);
  await expect(page.locator('#m-drill a.lnk[href*="assetId="]').first()).toHaveAttribute('href', /\/#\/assets\?viewMode=list&groupId=.*&assetId=/);
  // Проекты (метки экземпляров) в 27.x доступны: кнопка «В проект» на месте
  await expect(page.locator('#m-drill [data-a=proj]')).toBeVisible();
  await audit(page);
  // Клик по другому пункту меню закрывает область и возвращает ему активность
  await page.locator('ipn-navbar a.mc-navbar-item', { hasText: 'Активы' }).click();
  await expect(page.locator('#vr-root')).toBeHidden();
  await expect(page.locator('ipn-navbar a.mc-navbar-item', { hasText: 'Активы' })).toHaveClass(/mc-active/);
  await expect(item).not.toHaveClass(/mc-active/);
  // Повторное открытие с клавиатуры
  await page.waitForURL(/#\/assets$/);
  await item.focus(); await page.keyboard.press('Enter');
  await page.evaluate(() => window.dispatchEvent(new HashChangeEvent('hashchange')));
  await expect(page.locator('#vr-root')).toBeVisible();
});

test('Интерфейс 27.x: блок в карточке экземпляра внутри shadow DOM, экземпляр из hash', async ({ page }) => {
  const A = '1e5566a8e0c000010000000000000012_1e5566a8e0c000010000000000000012_1e1e0794348140010000000000052b21';
  await page.goto('/tests/uitest/?ui=legacy&theme=light#/assets/vulnerability-card?vulnerabilityId=1e1e0794-3481-4001-0000-000000052b21&vulnerabilityInstanceId=' + A);
  await page.locator('ipn-navbar #vr-menu-item').waitFor();
  await page.evaluate(() => {
    // Оболочка 27.x: контент внутри shadow root, как ips-shell-remote-app
    const host = document.createElement('div'); host.id = 'legacy-shell'; host.attachShadow({ mode: 'open' });
    document.querySelector('main').appendChild(host);
    chrome.runtime.getURL = path => '/' + path;
    window.__created = [];
    const x = window.VR.ext; window.VR.ext = async (op, p) => { if (op === 'jira-create') window.__created.push(p); return x(op, p); };
  });
  await page.addScriptTag({ url: '/content/cards.js' });
  // Карточка отрисовывается позже и только внутри shadow root: наблюдатель за document.body этого не видит
  await page.waitForTimeout(1500);
  await page.evaluate(() => {
    document.getElementById('legacy-shell').shadowRoot.innerHTML = '<div class="vulner"><div class="vulner__title">Уязвимость CVE-2025-49723</div><div class="vulner__primary-info"><div class="vulner-info-section"><div class="vulner-info-section__title">Описание</div><div>Описание</div></div><div class="vulner-info-section"><div class="vulner-info-section__title">Как исправить</div><div>Обновите</div></div><div class="vulner-info-section"><div class="vulner-info-section__title">Ссылки</div><div><a href="https://nvd.nist.gov/vuln/detail/CVE-2025-49723">nvd</a></div></div></div></div>';
  });
  const btn = page.locator('#legacy-shell .vr-cb [data-act=jira-inst]');
  await expect(btn).toHaveCount(1, { timeout: 8000 });
  await expect(page.locator('#legacy-shell .vr-cb')).toHaveCount(1);
  page.once('dialog', d => d.accept());
  await btn.click();
  await expect(page.locator('#legacy-shell .vr-cb [data-role=st]')).toContainText('VM-101');
  const created = await page.evaluate(() => window.__created);
  expect(created).toHaveLength(1);
  expect(created[0].ids).toEqual([A]);
  // Повторные проверки по таймеру не дублируют блок
  await page.waitForTimeout(2500);
  await expect(page.locator('#legacy-shell .vr-cb')).toHaveCount(1);
});

test('Даты ДД-ММ-ГГГГ: таблица выборки, сортировка по дате, панель патчей, CSV', async ({ page }) => {
  await openWorkspace(page);
  await run(page, 'm-run');
  await page.locator('#m-out [data-drill="overdue"]').click();
  const table = page.locator('#m-drill table');
  await expect(table).toBeVisible();
  const ths = await table.locator('th').allTextContents();
  const di = ths.findIndex(t => /Обнаружена/.test(t));
  expect(di).toBeGreaterThan(0);
  const col = async () => (await table.locator('tr:not(.hide)').evaluateAll((rows, di) => rows.filter(r => r.querySelector('td')).map(r => r.children[di].textContent.trim()), di));
  const before = await col();
  expect(before.length).toBeGreaterThan(3);
  for (const d of before) expect(d).toMatch(/^\d{2}-\d{2}-\d{4}$/);
  // Снимок показателей и подпись отчета тоже в новом формате
  await expect(page.locator('#m-info')).toHaveText(/готово|снимок от \d{2}-\d{2}-\d{4} \d{2}:\d{2}/);
  // Сортировка по колонке даты хронологическая, а не строковая
  const iso = s => s.slice(6, 10) + s.slice(3, 5) + s.slice(0, 2);
  await table.locator('th').nth(di).click();
  await expect(table.locator('th').nth(di)).toHaveAttribute('aria-sort', 'ascending');
  const asc = (await col()).map(iso);
  expect(asc).toEqual([...asc].sort());
  await table.locator('th').nth(di).click();
  const desc = (await col()).map(iso);
  expect(desc).toEqual([...desc].sort().reverse());
  // Патчи: дата выпуска
  await page.locator('.tabs button[data-t="patches"]').click();
  await run(page, 'pt-run');
  const pt = page.locator('.pane[data-t="patches"] table').first();
  const pths = await pt.locator('th').allTextContents();
  const pi = pths.findIndex(t => /Выпущен/.test(t));
  await expect(pt.locator('tr').nth(1).locator('td').nth(pi)).toHaveText(/^\d{2}-\d{2}-\d{4}$/);
  // CSV выборки: даты в том же формате
  await page.locator('.tabs button[data-t="overview"]').click();
  const dl = page.waitForEvent('download');
  await page.locator('#m-drill [data-a=csv]').click();
  const file = await dl;
  const csv = fs.readFileSync(await file.path(), 'utf8');
  expect(csv).toMatch(/\b\d{2}-\d{2}-\d{4}\b/);
  expect(csv).not.toMatch(/\b\d{4}-\d{2}-\d{2}T/);
});

test('Экспериментальный функционал: пять блоков работают на моках, отчёт выгружается, доступность', async ({ page }) => {
  await openWorkspace(page);
  await page.locator('#tab-experiment').click();
  await expect(page.locator('#pane-experiment .page-heading h2')).toHaveText('Экспериментальный функционал');
  // 1. Отчёт по учётным записям
  await page.locator('#xp-cred-run').click();
  await expect(page.locator('#xp-cred-info')).toContainText('учётных записей 2');
  await expect(page.locator('#xp-cred-rep')).toBeVisible();
  await expect(page.locator('#xp-cred-out table')).toHaveCount(2);
  // отчёт HTML: пароли по умолчанию скрыты
  const dl = page.waitForEvent('download');
  await page.locator('#xp-cred-html').click();
  const file = await (await dl).path();
  const html = fs.readFileSync(file, 'utf8');
  expect(html).toMatch(/K21/);
  expect(html).toMatch(/K23/);
  expect(html).not.toMatch(/P@ss/);
  // CSV с паролями
  await page.locator('#xp-cred-show').check();
  const dl2 = page.waitForEvent('download');
  await page.locator('#xp-cred-csv').click();
  const csv = fs.readFileSync(await (await dl2).path(), 'utf8');
  expect(csv).toMatch(/postgres/);
  // 2. Сканирование по выборке
  await page.locator('#xp-scan-pdql').fill('filter(WindowsHost)');
  await page.locator('#xp-scan-preview').click();
  await expect(page.locator('#xp-scan-info')).toContainText('целей 2');
  await expect(page.locator('#xp-scan-out table tr')).not.toHaveCount(0);
  await page.locator('#xp-scan-task').selectOption('t1');
  await expect(page.locator('#xp-scan-apply')).toBeEnabled();
  page.once('dialog', d => d.accept());
  await page.locator('#xp-scan-apply').click();
  await expect(page.locator('#xp-scan-info')).toContainText('цели записаны');
  // 3. Группы
  await page.locator('#xp-grp-load').click();
  await expect(page.locator('#xp-grp-info')).toContainText('групп: 2');
  const gbox = page.locator('#xp-grp-out .box[data-gid]').first();
  await gbox.locator('.xp-grp-check').click();
  await expect(gbox.locator('.xp-grp-st')).toContainText('активов: 42');
  page.once('dialog', d => d.accept());
  await gbox.locator('.xp-grp-save').click();
  await expect(gbox.locator('.xp-grp-st')).toContainText('сохранено');
  // 4. Исключения
  await page.locator('#xp-excl-load').click();
  await expect(page.locator('#xp-excl-info')).toContainText('дубликатов');
  page.once('dialog', d => d.accept());
  await page.locator('#xp-excl-out .xp-excl-dedup').first().click();
  await expect(page.locator('#xp-excl-out .xp-excl-st').first()).toContainText('убрано сетей 1');
  // 5. Модель актива
  await page.locator('#xp-model-load').click();
  await expect(page.locator('#xp-model-info')).toContainText('полей: 3');
  await expect(page.locator('#xp-model-out tr.click')).toHaveCount(3);
  await audit(page);
  await noPageOverflow(page);
});

test('Цели задачи: устаревшие выборки не применяются, параметры записи зафиксированы', async ({ page }) => {
  await openWorkspace(page);
  await page.locator('#tab-experiment').click();
  await page.evaluate(() => {
    const reads = [], writes = [];
    VR.pdqlTargets = inputs => new Promise((resolve, reject) => reads.push({
      inputs, reject, finish: target => resolve({ targets: [target], hosts: [{ host: target, target }], noTarget: 0 }),
    }));
    VR.tasks = () => new Promise(resolve => { window.__finishTasks = () => resolve([{ id: 't1', name: 'Задача' }, { id: 't2', name: 'Другая задача' }]); });
    VR.task = id => new Promise(resolve => { window.__finishTask = () => resolve({ id }); });
    VR.taskBodyWithTargets = (src, targets, options) => ({ src, targets, options });
    VR.updateTask = async (id, body) => { writes.push({ id, body }); };
    window.__scan = { reads, writes };
  });
  const pdql = page.locator('#xp-scan-pdql'), fqdn = page.locator('#xp-scan-fqdn');
  const preview = page.locator('#xp-scan-preview'), apply = page.locator('#xp-scan-apply');
  const out = page.locator('#xp-scan-out'), task = page.locator('#xp-scan-task');
  await pdql.fill('filter(WindowsHost)');
  await preview.click();
  await expect.poll(() => page.evaluate(() => window.__scan.reads.length)).toBe(1);
  await pdql.fill('filter(LinuxHost)');
  await preview.click();
  await page.evaluate(() => window.__scan.reads[1].finish('текущая цель'));
  await expect(out).toContainText('текущая цель');
  await expect(apply).toBeDisabled();
  await page.evaluate(() => { window.__scan.reads[0].finish('устаревшая цель'); window.__finishTasks(); });
  await expect(out).not.toContainText('устаревшая цель');
  await task.selectOption('t1');
  await expect(apply).toBeEnabled();

  await fqdn.uncheck();
  await expect(apply).toBeDisabled();
  await preview.click();
  await page.evaluate(() => window.__scan.reads[2].reject(new Error('Ошибка выборки')));
  await expect(page.locator('#xp-scan-err')).toHaveText('Ошибка выборки');
  await expect(out).toBeEmpty();
  await expect(apply).toBeDisabled();

  await preview.click();
  await page.evaluate(() => window.__scan.reads[3].finish('подтверждённая цель'));
  await expect(apply).toBeEnabled();
  page.once('dialog', dialog => dialog.accept());
  await apply.click();
  for (const field of [pdql, fqdn, task, preview, apply, page.locator('#xp-scan-run')]) await expect(field).toBeDisabled();
  await page.evaluate(() => {
    const shadow = document.getElementById('vr-root').shadowRoot;
    shadow.getElementById('xp-scan-task').value = 't2';
    shadow.getElementById('xp-scan-fqdn').checked = true;
    window.__finishTask();
  });
  await expect(page.locator('#xp-scan-info')).toContainText('цели записаны (1)');
  expect(await page.evaluate(() => window.__scan.writes)).toEqual([{
    id: 't1', body: { src: { id: 't1' }, targets: ['подтверждённая цель'], options: { preferFqdn: false, preserveSchedule: true } },
  }]);
  await expect(apply).toBeDisabled();
});

test('Исключения: можно убрать дубликаты активов и групп без дубликатов сетей', async ({ page }) => {
  await openWorkspace(page);
  await page.locator('#tab-experiment').click();
  await page.evaluate(() => {
    VR.exclusionList = async () => [{ id: 'e1', name: 'Исключение', counts: { networks: 1, assets: 4, groups: 2, dupNetworks: 0, dupAssets: 2, dupGroups: 1 } }];
    VR.dedupExclusion = async () => ({ removed: { networks: 0, assets: 2, groups: 1 } });
  });
  await run(page, 'xp-excl-load');
  await expect(page.locator('#xp-excl-info')).toContainText('дубликатов всего: 3');
  const button = page.locator('#xp-excl-out .xp-excl-dedup');
  await expect(button).toHaveText('Убрать дубликаты (3)');
  page.once('dialog', dialog => dialog.accept());
  await button.click();
  await expect(page.locator('#xp-excl-out .xp-excl-st')).toHaveText('убрано сетей 0, активов 2, групп 1');
});

test('Карточка CVE показывает внешние данные до ответа MaxPatrol', async ({ page }) => {
  await openWorkspace(page);
  await page.locator('#tab-cve').click();
  await page.evaluate(() => {
    const base = VR.instanceContext;
    VR.instanceContext = options => new Promise(resolve => {
      window.__releaseMpCve = async () => resolve(await base(options));
    });
  });
  await page.locator('#c-cves').fill('CVE-2025-49723');
  await page.locator('#c-run').click();
  await expect(page.locator('#c-out .cve')).toBeVisible();
  await expect(page.locator('#c-out .mp')).toContainText('Загружаем экземпляры MaxPatrol');
  await page.evaluate(() => window.__releaseMpCve());
  await expect(page.locator('#c-run')).toBeEnabled();
  await expect(page.locator('#c-out .mp-pick')).toBeVisible();
});

test('Предпросмотр 50 целей требует полной выборки перед записью', async ({ page }) => {
  await openWorkspace(page);
  await page.locator('#tab-experiment').click();
  await page.evaluate(() => {
    const base = VR.pdqlTargets;
    window.__scanLimits = [];
    VR.pdqlTargets = async args => {
      window.__scanLimits.push(args.limit);
      return { ...(await base(args)), truncated: args.limit === 50 };
    };
  });
  await page.locator('#xp-scan-pdql').fill('filter(WindowsHost)');
  await page.locator('#xp-scan-preview').click();
  await page.locator('#xp-scan-task').selectOption('t1');
  await expect(page.locator('#xp-scan-apply')).toBeDisabled();
  await page.locator('#xp-scan-full').click();
  await expect(page.locator('#xp-scan-apply')).toBeEnabled();
  expect(await page.evaluate(() => window.__scanLimits)).toEqual([50, 5000]);
});

test('Зависший HTTP-запрос очереди: таймаут снимает загрузку, повтор загружает данные', async ({ page }) => {
  await openWorkspace(page);
  await page.evaluate(() => {
    VR.queue = window.__realTransport.queue;
    VR.pdql = window.__realTransport.pdql;
    VR.post = async () => ({ token: 'test-token' });
    const timeout = AbortSignal.timeout.bind(AbortSignal);
    AbortSignal.timeout = ms => { window.__deadlineMs = ms; return timeout(50); };
    window.fetch = async (_, { signal }) => new Promise((_, reject) => signal.addEventListener('abort', () => { window.__requestAborted = true; reject(signal.reason); }, { once: true }));
  });
  await page.locator('#tab-queue').click();
  await page.locator('#q-min').fill('7');
  await run(page, 'q-run');
  await expect(page.locator('#q-err')).toContainText('5 минут');
  await expect(page.locator('#q-info .spin')).toHaveCount(0);
  expect(await page.evaluate(() => window.__requestAborted)).toBe(true);
  expect(await page.evaluate(() => window.__deadlineMs)).toBeLessThanOrEqual(300000);
  await page.evaluate(() => { window.fetch = async () => ({ ok: true, json: async () => ({ records: [{ Soft: 'Recovery Test', Ver: '1.0', N: 1, Hosts: 1, MaxScore: 7 }] }) }); });
  await run(page, 'q-run');
  await expect(page.locator('#q-err')).toBeEmpty();
  await expect(page.locator('#q-out')).toContainText('Recovery Test');
});
