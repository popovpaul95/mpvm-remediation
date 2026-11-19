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
