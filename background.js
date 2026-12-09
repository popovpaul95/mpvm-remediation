'use strict';
// Дата ГГГГ-ММ-ДД для показа: ДД-ММ-ГГГГ
const ruDate = v => { const s = String(v || ''); return /^\d{4}-\d{2}-\d{2}/.test(s) ? `${s.slice(8, 10)}-${s.slice(5, 7)}-${s.slice(0, 4)}` : s; };
// Service worker: внешние источники по CVE, настройки, кэши и общий расчёт очереди.

const DEFAULT_SETTINGS = {
  epssEnabled: true,
  kevEnabled: true,
  nvdEnabled: true,
  nvdApiKey: '',
  ghEnabled: false,
  ghToken: '',
  slaCritDays: 1,      // приказ ФСТЭК 117: критические 24 часа
  slaHighDays: 7,      //                   высокие 7 дней
  slaMedDays: 30,      // внутренняя норма
  slaLowDays: 90,
  queueLimit: 300,
  queueAutoEnabled: true,
  queueQuietStart: '02:00',
  queueQuietEnd: '04:00',
  sameTabLinks: true, // переходы с дашборда в текущей вкладке
  // Jira: Cloud (email + API token, Basic) или Server/DC (персональный токен, Bearer)
  jiraUrl: '',
  jiraAuth: 'basic',
  jiraUser: '',
  jiraToken: '',
  jiraProject: '',
  jiraIssueType: 'Task',
  jiraLabels: 'maxpatrol-vm',
  jiraTagInstances: true, // ставить метку jira:KEY на экземпляры уязвимостей в MaxPatrol
};

const TTL = { epss: 24 * 3600e3, kev: 24 * 3600e3, nvd: 7 * 24 * 3600e3, gh: 7 * 24 * 3600e3 };
const URLS = {
  epss: 'https://api.first.org/data/v1/epss',
  kev: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  nvd: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
  gh: 'https://api.github.com/search/repositories',
};
const CVE_RE = /CVE-\d{4}-\d{4,}/gi;

const LOG = [];
function log(level, msg) {
  LOG.push({ t: new Date().toISOString(), level, msg: String(msg).slice(0, 300) });
  if (LOG.length > 200) LOG.shift();
}

const storeGet = keys => new Promise((resolve, reject) => chrome.storage.local.get(keys, value => {
  const error = chrome.runtime.lastError;
  if (error) reject(new Error(error.message)); else resolve(value);
}));
const storeSet = obj => new Promise((resolve, reject) => chrome.storage.local.set(obj, () => {
  const error = chrome.runtime.lastError;
  if (error) reject(new Error(error.message)); else resolve();
}));
const storageUpdates = new Map();
async function updateStored(key, update) {
  const previous = storageUpdates.get(key) || Promise.resolve();
  const next = previous.catch(() => {}).then(async () => {
    const stored = await storeGet([key]);
    const value = update(stored[key]);
    if (value !== stored[key]) await storeSet({ [key]: value });
    return value;
  });
  storageUpdates.set(key, next);
  try { return await next; }
  finally { if (storageUpdates.get(key) === next) storageUpdates.delete(key); }
}
const saveCache = (key, entries) => updateStored(key, cached => ({ ...cached, ...entries }));
async function settings() {
  const { vr_settings } = await storeGet(['vr_settings']);
  return { ...DEFAULT_SETTINGS, ...(vr_settings || {}) };
}
function normCves(list) {
  const out = new Set();
  (list || []).forEach(s => { const m = String(s || '').toUpperCase().match(CVE_RE); if (m) m.forEach(c => out.add(c)); });
  return [...out];
}
function num(v) { if (v == null || v === '') return null; const n = parseFloat(String(v).replace(',', '.')); return Number.isFinite(n) ? n : null; }

async function withNetworkTimeout(run, ms = 20000) {
  const signal = AbortSignal.timeout(ms);
  try { return await run(signal); }
  catch (e) {
    if (signal.aborted) throw new Error(`Превышено время ожидания ответа (${Math.ceil(ms / 1000)} с)`);
    throw e;
  }
}
async function fetchJson(url, headers, timeout = 20000) {
  return withNetworkTimeout(async signal => {
    const r = await fetch(url, { headers: { Accept: 'application/json', ...(headers || {}) }, signal });
    if (!r.ok) throw new Error(`HTTP ${r.status}: ${(await r.text()).slice(0, 120)}`);
    return r.json();
  }, timeout);
}

async function epss(cves) {
  const now = Date.now();
  const { vr_epss } = await storeGet(['vr_epss']);
  let cache = vr_epss || {};
  const need = cves.filter(c => !cache[c] || now - cache[c].ts > TTL.epss);
  const entries = {};
  for (let i = 0; i < need.length; i += 100) {
    const batch = need.slice(i, i + 100);
    try {
      const d = await fetchJson(`${URLS.epss}?cve=${batch.join(',')}`);
      const seen = new Set();
      if (!Array.isArray(d?.data)) throw new Error('некорректный ответ источника');
      d.data.forEach(x => { entries[x.cve] = { epss: num(x.epss), percentile: num(x.percentile), date: x.date, ts: now }; seen.add(x.cve); });
      batch.filter(c => !seen.has(c)).forEach(c => { entries[c] = { epss: null, percentile: null, date: null, ts: now }; });
    } catch (e) { log('WARN', `EPSS: ${e.message}`); break; }
  }
  if (Object.keys(entries).length) cache = await saveCache('vr_epss', entries);
  const out = {}; cves.forEach(c => { if (cache[c]) out[c] = cache[c]; });
  return out;
}

let kevRequest;
async function fetchKev() {
  const d = await fetchJson(URLS.kev);
  if (!Array.isArray(d?.vulnerabilities)) throw new Error('CISA вернула некорректный каталог');
  const byCve = {};
  for (const v of d.vulnerabilities) {
    byCve[v.cveID] = { vendor: v.vendorProject, product: v.product, name: v.vulnerabilityName, dateAdded: v.dateAdded, dueDate: v.dueDate, ransomware: v.knownRansomwareCampaignUse, action: v.requiredAction };
  }
  const cat = { ts: Date.now(), dateReleased: d.dateReleased, count: d.count, byCve };
  await storeSet({ vr_kev: cat });
  log('INFO', `KEV обновлен: ${d.count}`);
  return cat;
}
async function kevCatalog(force) {
  const now = Date.now();
  const { vr_kev } = await storeGet(['vr_kev']);
  if (!force && vr_kev && now - vr_kev.ts < TTL.kev) return vr_kev;
  try {
    kevRequest ||= fetchKev().finally(() => { kevRequest = null; });
    return await kevRequest;
  } catch (e) {
    log('WARN', `KEV: ${e.message}`);
    return { ts: 0, byCve: {}, ...vr_kev, error: e.message };
  }
}

function parseNvd(item) {
  const c = item?.cve; if (!c) return null;
  const m = c.metrics || {};
  const pick = arr => (arr && arr.length) ? arr.find(x => x.type === 'Primary') || arr[0] : null;
  const v40 = pick(m.cvssMetricV40), v31 = pick(m.cvssMetricV31), v2 = pick(m.cvssMetricV2);
  const ssvcRaw = pick(m.ssvcV203);
  const opts = ssvcRaw?.ssvcData?.options || ssvcRaw?.options || null;
  const optVal = key => { for (const o of (opts || [])) { if (!o) continue; const k = Object.keys(o).find(x => x.replace(/[\s_]/g, '').toLowerCase() === key); if (k) return o[k]; } return null; };
  const desc = (c.descriptions || []).find(d => d.lang === 'en')?.value || '';
  return {
    published: c.published, lastModified: c.lastModified, status: c.vulnStatus, cisaExploitAdd: c.cisaExploitAdd || null,
    cvss40: v40 ? { score: v40.cvssData?.baseScore, vector: v40.cvssData?.vectorString, severity: v40.cvssData?.baseSeverity } : null,
    cvss31: v31 ? { score: v31.cvssData?.baseScore, vector: v31.cvssData?.vectorString, severity: v31.cvssData?.baseSeverity } : null,
    cvss2: v2 ? { score: v2.cvssData?.baseScore, vector: v2.cvssData?.vectorString } : null,
    ssvc: opts ? { exploitation: optVal('exploitation'), automatable: optVal('automatable'), impact: optVal('technicalimpact') } : null,
    cwes: (c.weaknesses || []).flatMap(w => (w.description || []).map(d => d.value)).filter(x => x && !/NVD-CWE/.test(x)).slice(0, 3),
    // Ссылки NVD с тегами: Patch, Vendor Advisory, Mitigation, Third Party Advisory, Exploit
    refs: (c.references || []).filter(r => (r.tags || []).some(t => /Patch|Vendor Advisory|Mitigation|Third Party Advisory|Exploit/i.test(t))).slice(0, 12).map(r => ({ url: r.url, tags: r.tags || [] })),
    description: desc.slice(0, 600),
  };
}

async function nvd(cves, s) {
  const now = Date.now();
  const { vr_nvd } = await storeGet(['vr_nvd']);
  let cache = vr_nvd || {};
  const need = cves.filter(c => !cache[c] || now - cache[c].ts > TTL.nvd);
  const headers = s.nvdApiKey ? { apiKey: s.nvdApiKey } : {};
  const entries = {};
  for (let i = 0; i < need.length; i += 100) {
    const batch = need.slice(i, i + 100);
    try {
      const d = await fetchJson(`${URLS.nvd}?cveIds=${batch.join(',')}`, headers);
      if (!Array.isArray(d?.vulnerabilities)) throw new Error('некорректный ответ источника');
      const found = new Map(d.vulnerabilities.map(item => [item?.cve?.id, parseNvd(item)]));
      const ts = Date.now();
      for (const cve of batch) entries[cve] = { ...(found.get(cve) || { missing: true }), ts };
    } catch (e) { log('WARN', `NVD: ${e.message}`); break; }
  }
  if (Object.keys(entries).length) cache = await saveCache('vr_nvd', entries);
  const out = {}; cves.forEach(c => { if (cache[c]) out[c] = cache[c]; });
  return { data: out, skipped: need.filter(c => !cache[c] || now - cache[c].ts > TTL.nvd).length };
}

async function github(cve, s) {
  const now = Date.now();
  const { vr_gh } = await storeGet(['vr_gh']);
  const cache = vr_gh || {};
  if (cache[cve] && now - cache[cve].ts < TTL.gh) return cache[cve];
  const headers = s.ghToken ? { Authorization: 'Bearer ' + s.ghToken } : {};
  const d = await fetchJson(`${URLS.gh}?q=${encodeURIComponent(cve)}&sort=stars&order=desc&per_page=5`, headers);
  cache[cve] = { ts: now, count: d.total_count || 0, items: (d.items || []).map(r => ({ name: r.full_name, url: r.html_url, stars: r.stargazers_count, updated: r.pushed_at })) };
  await storeSet({ vr_gh: cache });
  return cache[cve];
}

function verdict(sig, s) {
  const kev = sig.kev, ep = sig.epss?.epss, trend = !!sig.mp?.trend, expl = !!sig.mp?.exploit;
  const score = sig.mp?.score ?? sig.nvd?.cvss31?.score ?? sig.nvd?.cvss40?.score ?? null;
  const reasons = [];
  let level = 'P3', title = 'Плановое устранение';
  if (kev) { level = 'P0'; title = 'Эксплуатируется в атаках (CISA KEV)'; reasons.push(`KEV с ${ruDate(kev.dateAdded)}${kev.ransomware === 'Known' ? ', используется в ransomware' : ''}`); }
  else if (trend) { level = 'P0'; title = 'Трендовая уязвимость (экспертиза PT)'; reasons.push('отмечена PT как трендовая'); }
  else if (ep != null && ep >= 0.5) { level = 'P1'; title = 'Высокая вероятность эксплуатации'; reasons.push(`EPSS ${(ep * 100).toFixed(0)}%`); }
  else if (expl || (ep != null && ep >= 0.1)) { level = 'P2'; title = 'Есть эксплойт или заметный EPSS'; if (expl) reasons.push('публичный эксплойт'); if (ep != null && ep >= 0.1) reasons.push(`EPSS ${(ep * 100).toFixed(0)}%`); }
  if (score != null && score >= 9 && level === 'P3') { level = 'P2'; title = 'Критический CVSS'; }
  if (sig.nvd?.ssvc?.exploitation && /active/i.test(sig.nvd.ssvc.exploitation)) { if (level !== 'P0') { level = 'P0'; title = 'Активная эксплуатация (NVD SSVC)'; } reasons.push('SSVC: Active'); }
  if (sig.bdu?.length) reasons.push(`в БДУ ФСТЭК: ${sig.bdu.map(b => b.id).slice(0, 2).join(', ')}`);
  const sla = (score != null && score >= 9) ? s.slaCritDays : (score != null && score >= 7) ? s.slaHighDays : (score != null && score >= 4) ? s.slaMedDays : s.slaLowDays;
  return { level, title, reasons, slaDays: sla, score };
}

// ── Jira REST ─────────────────────────────────────────────────────────────
function jiraHeaders(s) {
  const h = { Accept: 'application/json', 'Content-Type': 'application/json' };
  if (s.jiraAuth === 'bearer') h.Authorization = 'Bearer ' + (s.jiraToken || '').trim();
  else h.Authorization = 'Basic ' + btoa(`${(s.jiraUser || '').trim()}:${(s.jiraToken || '').trim()}`);
  return h;
}
function jiraBase(s) {
  const base = String(s.jiraUrl || '').trim().replace(/\/+$/, '');
  if (!base) throw new Error('Не задан адрес Jira (настройки)');
  if (!s.jiraToken?.trim()) throw new Error('Не задан токен Jira (настройки)');
  let url;
  try { url = new URL(base); } catch (_) {}
  if (!url || !['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) throw new Error('Укажите полный HTTP(S)-адрес Jira без учетных данных и параметров');
  return base;
}
async function jira(method, path, body, s) {
  s ??= await settings();
  const base = jiraBase(s);
  let r, text;
  try { await withNetworkTimeout(async signal => {
    r = await fetch(base + path, { method, headers: jiraHeaders(s), body: body != null ? JSON.stringify(body) : undefined, signal });
    text = await r.text();
  }, 30000); }
  catch (e) { throw new Error(`Jira ${base} недоступна: ${e.message}${method !== 'GET' ? '. Результат операции неизвестен; проверьте Jira перед повтором' : ''}`); }
  if (!r.ok) {
    let msg = text.slice(0, 300);
    try { const j = JSON.parse(text); msg = [...(j.errorMessages || []), ...Object.entries(j.errors || {}).map(([k, v]) => `${k}: ${v}`)].join('; ') || msg; } catch (_) {}
    if (r.status === 401) msg = 'Jira отвергла учетные данные (401). Cloud: email + API token, Server/DC: персональный токен (Bearer)';
    throw Object.assign(new Error(`Jira HTTP ${r.status}: ${msg}`), { status: r.status });
  }
  return text ? JSON.parse(text) : null;
}
// Приоритет Jira по уровню: имена стандартные, при отсутствии в проекте Jira вернет ошибку и поле уберется
const JIRA_PRIORITY = { P0: 'Highest', P1: 'High', P2: 'Medium', P3: 'Low' };
const jiraSearchPaths = new Map();

const OPS = {
  'jira-test': async () => {
    const s = await settings();
    const [me, info] = await Promise.all([
      jira('GET', '/rest/api/2/myself', undefined, s),
      jira('GET', '/rest/api/2/serverInfo', undefined, s).catch(() => null),
    ]);
    if (info?.deploymentType === 'Cloud') jiraSearchPaths.set(jiraBase(s), '/search/jql');
    return { user: me.displayName || me.name || me.emailAddress, version: info?.version || '?', deploymentType: info?.deploymentType || '?' };
  },
  'jira-projects': async () => {
    const list = await jira('GET', '/rest/api/2/project');
    return (list || []).map(p => ({ key: p.key, name: p.name })).slice(0, 200);
  },
  'jira-issuetypes': async p => {
    const proj = await jira('GET', `/rest/api/2/project/${encodeURIComponent(p.project)}`);
    return (proj.issueTypes || []).filter(t => !t.subtask).map(t => t.name);
  },
  'jira-create': async p => {
    const s = await settings();
    const fields = {
      project: { key: p.project || s.jiraProject },
      issuetype: { name: p.issueType || s.jiraIssueType || 'Task' },
      summary: String(p.summary || '').slice(0, 250),
      description: String(p.description || ''),
      labels: [...new Set([...(s.jiraLabels || '').split(/[,\s]+/).filter(Boolean), ...(p.labels || [])])],
    };
    if (p.priority && JIRA_PRIORITY[p.priority]) fields.priority = { name: JIRA_PRIORITY[p.priority] };
    if (p.dueDate) fields.duedate = p.dueDate;
    let created;
    try { created = await jira('POST', '/rest/api/2/issue', { fields }, s); }
    catch (e) {
      // Проект без приоритетов/сроков: повторяем без необязательных полей
      if (e.status === 400 && /priority|duedate/i.test(e.message)) { delete fields.priority; delete fields.duedate; created = await jira('POST', '/rest/api/2/issue', { fields }, s); }
      else throw e;
    }
    const base = jiraBase(s);
    return { key: created.key, id: created.id, url: `${base}/browse/${created.key}` };
  },
  'jira-attach': async p => {
    const s = await settings();
    const base = jiraBase(s);
    const fd = new FormData();
    fd.append('file', new Blob([p.content || ''], { type: p.mime || 'text/csv;charset=utf-8' }), p.filename || 'export.csv');
    const h = jiraHeaders(s); delete h['Content-Type']; h['X-Atlassian-Token'] = 'no-check';
    try { return await withNetworkTimeout(async signal => {
      const r = await fetch(`${base}/rest/api/2/issue/${encodeURIComponent(p.key)}/attachments`, { method: 'POST', headers: h, body: fd, signal });
      if (!r.ok) throw new Error(`Jira вложение HTTP ${r.status}: ${(await r.text()).slice(0, 200)}`);
      const j = await r.json();
      return { ok: true, filename: j?.[0]?.filename || p.filename };
    }, 30000); } catch (e) { throw new Error(`${e.message}. Проверьте вложения в Jira перед повтором`); }
  },
  'jira-search': async p => {
    const s = await settings(), base = jiraBase(s);
    const jql = p.jql || `labels = "${p.label}" ORDER BY created DESC`;
    const params = new URLSearchParams({ jql, maxResults: p.max || 20, fields: 'summary,status,assignee,duedate,created' });
    const search = path => jira('GET', `/rest/api/2${path}?${params}`, undefined, s);
    const path = jiraSearchPaths.get(base) || (/\.atlassian\.net$/i.test(new URL(base).hostname) ? '/search/jql' : '/search');
    let r;
    try { r = await search(path); }
    catch (e) {
      if (path !== '/search' || ![404, 410].includes(e.status)) throw e;
      r = await search('/search/jql');
      jiraSearchPaths.set(base, '/search/jql');
    }
    return (r.issues || []).map(i => ({ key: i.key, url: `${base}/browse/${i.key}`, summary: i.fields.summary, status: i.fields.status?.name, assignee: i.fields.assignee?.displayName || null, due: i.fields.duedate, created: i.fields.created }));
  },

  'settings-get': async () => settings(),
  'settings-set': async p => updateStored('vr_settings', saved => ({ ...DEFAULT_SETTINGS, ...saved, ...p.settings })),
  'queue-state': (p, sender) => exactQueue.state(p, sender),
  'queue-start': (p, sender) => exactQueue.start(p, sender),
  'kev-refresh': async () => { const c = await kevCatalog(true); return { count: c.count, dateReleased: c.dateReleased, error: c.error || null }; },
  'kev-lookup': async p => {
    const cves = normCves(p.cves);
    if (!cves.length) return { matches: [], checked: 0, error: null };
    if (!(await settings()).kevEnabled) return { matches: [], checked: 0, error: 'Источник CISA KEV отключён в настройках' };
    const catalog = await kevCatalog(false);
    return { matches: cves.filter(cve => catalog.byCve[cve]), checked: catalog.ts ? cves.length : 0, error: catalog.error || null, dateReleased: catalog.dateReleased };
  },
  'bdu-import': async p => {
    const map = p.map || {}, rows = Object.keys(map).length;
    const meta = { ts: Date.now(), rows, source: p.source || '' };
    await storeSet({ vr_bdu: { ...map, _meta: meta }, vr_bdu_meta: meta });
    return { rows };
  },
  'bdu-info': async () => (await storeGet(['vr_bdu_meta'])).vr_bdu_meta || (await storeGet(['vr_bdu'])).vr_bdu?._meta || null,
  'github': async p => { const c = normCves([p.cve])[0]; if (!c) throw new Error('Не распознан CVE'); return github(c, await settings()); },
  'log': async () => LOG.slice(),
  // Снимки тяжелых выборок между открытиями области (обновление только по кнопке)
  'cache-get': async p => { const k = 'vr_cache_' + p.key; const r = await storeGet([k]); return r[k] || null; },
  'cache-set': async p => { const k = 'vr_cache_' + p.key; await storeSet({ [k]: { ts: Date.now(), value: p.value } }); return { ok: true }; },
  'cve-verdicts': async p => {
    const s = await settings();
    return Object.fromEntries(Object.entries(p.signals || {}).map(([cve, signals]) => [cve, verdict(signals, s)]));
  },
  'enrich': async p => {
    const s = await settings();
    const cves = normCves(p.cves).slice(0, 200);
    if (!cves.length) return { cves: [], results: {} };
    const mp = p.mp || {};
    const [ep, kev, bduStore, nv] = await Promise.all([
      s.epssEnabled ? epss(cves) : {}, s.kevEnabled ? kevCatalog(false) : { byCve: {} },
      storeGet(['vr_bdu']), s.nvdEnabled && !p.skipNvd ? nvd(cves, s) : { data: {}, skipped: 0 },
    ]);
    const bdu = bduStore.vr_bdu || {};
    const results = {};
    cves.forEach(c => { const sig = { epss: ep[c] || null, kev: kev.byCve?.[c] || null, nvd: nv.data[c] || null, bdu: bdu[c] || null, mp: mp[c] || null }; results[c] = { ...sig, verdict: verdict(sig, s) }; });
    return { cves, results, meta: { kevDate: kev.dateReleased || null, kevError: kev.error || null, nvdSkipped: nv.skipped, bdu: bdu._meta || null } };
  },
};

if (typeof importScripts === 'function') importScripts('queue-background.js');

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.type === 'vr-queue-result') {
    exactQueue.result(msg, sender).then(result => sendResponse({ ok: true, result })).catch(e => {
      log('ERROR', `Очередь MP VM: ${e.message}`);
      sendResponse({ ok: false });
    });
    return true;
  }
  if (!msg || msg.type !== 'ext') return false;
  if (!Object.hasOwn(OPS, msg.op)) { sendResponse({ ok: false, error: `Неизвестная операция: ${msg.op}` }); return true; }
  const fn = OPS[msg.op];
  fn(msg.params || {}, sender).then(r => sendResponse({ ok: true, result: r })).catch(e => { log('ERROR', `${msg.op}: ${e.message}`); sendResponse({ ok: false, error: e.message }); });
  return true;
});
