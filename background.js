/* 后台 Service Worker
 *
 * 安全边界（扫描全程被动只读，不对目标站点发起任何探测）：
 * 1. 仅观察用户当前正在浏览的标签页主文档响应头，不使用 blocking 模式，不修改请求或响应；
 * 2. 扫描流程不包含 fetch / XMLHttpRequest / WebSocket，不向任何站点发起额外网络请求；
 * 3. 页面数据采集由 content script 在隔离环境中只读完成，不改动 DOM；
 *    为识别页面 JS 全局变量与 CSS 选择器（Wappalyzer 风格 js / dom 指纹），后台通过 chrome.scripting.executeScript
 *    在 MAIN world 执行 pageProbe —— 该函数只读取指定全局变量、判断候选全局名是否存在、执行 querySelector，
 *    不写入任何全局变量或 DOM、不调用页面函数、不读取表单值/存储值；探测失败时自动退化为仅用响应头与 DOM 快照识别；
 *    敏感信息发现只在已采集的 HTML / URL / 响应头 / 存储键值上做本地规则匹配；证件号、手机号、邮箱等命中值输出前脱敏；
 *    按用户要求，Cookie、sessionStorage / localStorage 与令牌的明文值会随报告保存在 chrome.storage.session（仅内存），
 *    供弹窗本地展示；这些明文不写入历史记录（chrome.storage.local）、不进入发送给 AI 的脱敏摘要与“复制报告”文本；
 * 4. “重载并抓头”只在用户主动点击时触发一次普通页面重载，并受冷却时间与频率上限约束；
 * 5. 扫描数据仅保存在本机内存与 chrome.storage，不上传；
 * 6. 可选“AI 分析”是唯一的外发网络请求：仅当用户在弹窗中填写自己的 API Key 并点击“开始 AI 分析”时，
 *    才把已脱敏的扫描摘要发送到用户配置的 OpenAI 兼容接口；请求只发往该接口，不携带 Cookie，不发送原始页面内容与完整密钥；
 *    API Key 仅保存在本机 chrome.storage，不上传到其他位置，也不会回传给页面。
 */
importScripts('technologies.js', 'rules.js', 'sensitive.js');

const ALLOWED_URLS = ['http://*/*', 'https://*/*'];
const RELOAD_COOLDOWN_MS = 3000;         // 两次重载之间的最小间隔
const RELOAD_WINDOW_MS = 60000;          // 频率统计窗口
const MAX_RELOADS_PER_WINDOW = 5;        // 每分钟最多重载次数
const MAX_HEADERS = 80;
const MAX_HEADER_VALUE_LEN = 4096;
const MAX_HTML_LEN = 400000;

const session = chrome.storage.session || null;
const mem = {};
const pendingReload = new Set();
const reloadLog = new Map();             // tabId -> 最近重载时间戳数组
const scanInFlight = new Map();          // tabId -> 进行中的扫描 Promise（合并并发扫描）
const spaScanTimers = new Map();         // tabId -> SPA 路由变化后的重扫定时器
const lastNavKey = new Map();            // tabId -> 上次导航 URL（去掉 hash）

function sGet(key) {
  // 同实例内优先读内存，避免 storage.session 写入尚未落盘时读到旧值
  if (Object.prototype.hasOwnProperty.call(mem, key)) return Promise.resolve(mem[key]);
  if (session) return session.get(key).then(function (o) { return o[key]; });
  return Promise.resolve(undefined);
}
function sSet(key, value) {
  mem[key] = value;
  if (session) return session.set((function () { const o = {}; o[key] = value; return o; })());
  return Promise.resolve();
}
function sDel(key) {
  delete mem[key];
  if (session) return session.remove(key);
  return Promise.resolve();
}

function isHttpUrl(url) {
  return typeof url === 'string' && /^https?:\/\//i.test(url);
}

function clip(value, max) {
  const s = String(value == null ? '' : value);
  return s.length > max ? s.slice(0, max) : s;
}

function strArray(value, maxItems, maxLen) {
  if (!Array.isArray(value)) return [];
  return value.slice(0, maxItems).map(function (x) { return clip(x, maxLen); });
}

/* 清洗 Cookie / 存储的键值对列表：限制条数与单个值长度 */
function sanitizePairs(raw, keyField, maxItems, maxLen) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (let i = 0; i < raw.length && out.length < maxItems; i++) {
    const it = raw[i];
    if (!it || typeof it !== 'object') continue;
    const key = clip(it[keyField], 160).trim();
    if (!key) continue;
    const item = {};
    item[keyField] = key;
    item.value = clip(it.value, maxLen);
    out.push(item);
  }
  return out;
}

/* 防御性清洗页面回传数据：限制体积与类型，避免异常消息撑爆内存 */
function sanitizeDom(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const metas = Array.isArray(raw.metas) ? raw.metas.slice(0, 80).map(function (m) {
    return { name: clip(m && m.name, 120), content: clip(m && m.content, 600) };
  }) : [];
  return {
    url: clip(raw.url, 2048),
    title: clip(raw.title, 300),
    html: clip(raw.html, MAX_HTML_LEN),
    scripts: strArray(raw.scripts, 300, 2048),
    links: strArray(raw.links, 200, 2048),
    metas: metas,
    cookieNames: strArray(raw.cookieNames, 60, 120),
    cookies: sanitizePairs(raw.cookies, 'name', 60, 2048),
    globals: strArray(raw.globals, 60, 120),
    dom: strArray(raw.dom, 40, 80),
    storageKeys: strArray(raw.storageKeys, 80, 140),
    sessionStore: sanitizePairs(raw.sessionStore, 'key', 60, 2048),
    localStore: sanitizePairs(raw.localStore, 'key', 60, 2048)
  };
}

/* ==================== Wappalyzer 风格页面探测（只读） ==================== */

/* 防御性清洗页面探测结果：限制键数量与字符串长度 */
function sanitizeProbe(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const globals = {};
  if (raw.globals && typeof raw.globals === 'object') {
    Object.keys(raw.globals).slice(0, 80).forEach(function (k) {
      const v = raw.globals[k];
      if (v == null) return;
      const key = clip(k, 80);
      if (!key) return;
      globals[key] = clip(v, 200);
    });
  }
  const selectors = {};
  if (raw.selectors && typeof raw.selectors === 'object') {
    Object.keys(raw.selectors).slice(0, 80).forEach(function (k) {
      if (raw.selectors[k]) selectors[clip(k, 160)] = 1;
    });
  }
  return { globals: globals, names: strArray(raw.names, 160, 120), selectors: selectors };
}

/* 在页面 MAIN world 执行的只读探测函数。
 * 该函数会被序列化后注入页面上下文，必须自包含、无外部依赖、无副作用：
 *   1. 只读读取指定全局变量的值（字符串化并截断，对象/函数只记录类型）；
 *   2. 用 in 运算符检查候选全局变量名，并按前缀遍历 window 自有属性名；
 *   3. 对指定 CSS 选择器执行 document.querySelector。
 * 不写入任何全局变量或 DOM、不调用页面函数、不读取表单值、Cookie 或存储值。 */
function pageProbe(spec) {
  const out = { globals: {}, names: [], selectors: {} };
  try {
    const win = typeof window !== 'undefined' ? window : null;
    if (!win) return out;
    spec = spec || {};
    const toStr = function (v) {
      try {
        if (v == null) return null;
        const t = typeof v;
        if (t === 'string') return v.slice(0, 200);
        if (t === 'number' || t === 'boolean' || t === 'bigint') return String(v).slice(0, 200);
        return t; // object / function / symbol 仅记录类型
      } catch (e) { return 'unknown'; }
    };
    (spec.globals || []).forEach(function (path) {
      try {
        const parts = String(path).split('.');
        let cur = win;
        let ok = true;
        for (let i = 0; i < parts.length; i++) {
          if (cur == null) { ok = false; break; }
          const key = parts[i];
          if (!(key in Object(cur))) { ok = false; break; }
          cur = cur[key];
        }
        if (!ok) return;
        const s = toStr(cur);
        if (s != null) out.globals[path] = s;
      } catch (e) { /* 跨域或安全限制，忽略 */ }
    });
    const nameSet = {};
    (spec.names || []).forEach(function (name) {
      try {
        if (name && (name in win)) nameSet[name] = true;
      } catch (e) { /* ignore */ }
    });
    let ownProps = null;
    (spec.prefixes || []).forEach(function (prefix) {
      try {
        if (!ownProps) ownProps = Object.getOwnPropertyNames(win);
        for (let i = 0; i < ownProps.length; i++) {
          if (ownProps[i].indexOf(prefix) === 0) nameSet[ownProps[i]] = true;
        }
      } catch (e) { /* ignore */ }
    });
    out.names = Object.keys(nameSet).slice(0, 160);
    (spec.selectors || []).forEach(function (sel) {
      try {
        if (document.querySelector(sel)) out.selectors[sel] = 1;
      } catch (e) { /* 非法选择器，忽略 */ }
    });
  } catch (e) { /* ignore */ }
  return out;
}

/* 后台调用：在指定标签页 MAIN world 执行 pageProbe，失败或超时返回 null（引擎自动降级） */
function probePage(tabId) {
  return new Promise(function (resolve) {
    let spec;
    try {
      spec = TechRules.probeSpec();
    } catch (e) {
      return resolve(null);
    }
    let done = false;
    let timer = null;
    const finish = function (v) {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      resolve(v);
    };
    // 个别页面（冻结标签页、受限文档）可能迟迟不回调，超时后降级为仅 DOM / 响应头识别
    timer = setTimeout(function () { finish(null); }, 1200);
    try {
      chrome.scripting.executeScript({
        target: { tabId: tabId },
        world: 'MAIN',
        func: pageProbe,
        args: [spec]
      }, function (results) {
        if (chrome.runtime.lastError) return finish(null);
        const r = Array.isArray(results) && results[0] ? results[0].result : null;
        finish(sanitizeProbe(r));
      });
    } catch (e) {
      finish(null);
    }
  });
}

function emptySensitive() {
  return { scannedAt: Date.now(), findings: [], stats: { count: 0, critical: 0, high: 0, medium: 0, low: 0, totalHits: 0 } };
}

/* 观察主文档响应头（含 Server / X-Powered-By / Set-Cookie / CDN 头等）。非阻塞，仅旁观。 */
chrome.webRequest.onHeadersReceived.addListener(
  function (details) {
    if (details.type !== 'main_frame' || details.tabId < 0) return;
    if (!isHttpUrl(details.url)) return;
    const headers = {};
    let count = 0;
    (details.responseHeaders || []).forEach(function (h) {
      if (count >= MAX_HEADERS) return;
      const k = clip(h.name, 120).toLowerCase();
      if (!k) return;
      if (!headers[k]) { headers[k] = []; count++; }
      if (h.value != null && headers[k].length < 12) headers[k].push(clip(h.value, MAX_HEADER_VALUE_LEN));
    });
    sSet('hdr_' + details.tabId, { headers: headers, url: details.url, at: Date.now() });
    sDel('rep_' + details.tabId);
    sDel('ai_' + details.tabId);
    try {
      chrome.action.setBadgeText({ tabId: details.tabId, text: '' });
    } catch (e) { /* ignore */ }
  },
  { urls: ALLOWED_URLS },
  // extraHeaders 仅用于读取浏览器已收到的 Set-Cookie 等响应头（非阻塞、只读），用于分析 Cookie 安全属性
  ['responseHeaders', 'extraHeaders']
);

chrome.tabs.onRemoved.addListener(function (tabId) {
  sDel('hdr_' + tabId);
  sDel('rep_' + tabId);
  sDel('ai_' + tabId);
  pendingReload.delete(tabId);
  reloadLog.delete(tabId);
  lastNavKey.delete(tabId);
  const timer = spaScanTimers.get(tabId);
  if (timer) { clearTimeout(timer); spaScanTimers.delete(tabId); }
});

function urlKeyNoHash(u) { return String(u || '').split('#')[0]; }

/* SPA 路由变化（pushState / replaceState / 新文档导航）后的重扫调度：
 * 轮询标签页直到加载完成（最多约 2.4 秒），若 PAGE_READY 已完成扫描则直接复用，不重复计算。 */
function scheduleSpaScan(tabId) {
  const prev = spaScanTimers.get(tabId);
  if (prev) clearTimeout(prev);
  function run(attempt) {
    spaScanTimers.delete(tabId);
    chrome.tabs.get(tabId, function (tab) {
      if (chrome.runtime.lastError || !tab || !isHttpUrl(tab.url)) return;
      if (tab.status === 'loading') {
        if (attempt < 4) spaScanTimers.set(tabId, setTimeout(function () { run(attempt + 1); }, 600));
        return;
      }
      sGet('rep_' + tabId).then(function (cached) {
        // 页面加载完成的 PAGE_READY 流程可能刚刚产出新报告，2 秒内不重复扫描
        if (cached && cached.pageUrl === tab.url && (Date.now() - (cached.scannedAt || 0)) < 2000) return;
        scanTab(tabId).catch(function () { /* ignore */ });
      });
    });
  }
  spaScanTimers.set(tabId, setTimeout(function () { run(0); }, 450));
}

chrome.tabs.onUpdated.addListener(function (tabId, changeInfo, tab) {
  // 注意：不要在这里清理 hdr_/rep_ 响应头缓存。导航时 onUpdated('loading') 与 webRequest.onHeadersReceived
  // 的到达顺序并不固定，若在 loading 时删除，可能把刚刚捕获到的响应头删掉，导致退化为仅 DOM 识别。
  // 旧记录由 scanTab 按 URL 与时间戳校验失效，并在标签页关闭时清理。
  if (changeInfo.status === 'loading' && changeInfo.url) {
    try { chrome.action.setBadgeText({ tabId: tabId, text: '' }); } catch (e) { /* ignore */ }
  }
  if (changeInfo.url) {
    const key = urlKeyNoHash(changeInfo.url);
    const prevKey = lastNavKey.get(tabId);
    lastNavKey.set(tabId, key);
    // 仅 hash / 锚点变化不触发重扫；真实路由变化时清理旧页面报告，并在页面稳定后补扫（SPA 适配）。
    // 注意：pushState / replaceState 在 Chrome/Edge 中可能伴随 status:'loading' 事件到达，
    // 因此不能仅在非 loading 时调度，统一交给 scheduleSpaScan 轮询标签页状态直到加载完成。
    if (key !== prevKey && isHttpUrl(changeInfo.url)) {
      sDel('rep_' + tabId);
      sDel('ai_' + tabId);
      try { chrome.action.setBadgeText({ tabId: tabId, text: '' }); } catch (e) { /* ignore */ }
      scheduleSpaScan(tabId);
    }
  }
  if (changeInfo.status === 'complete' && pendingReload.has(tabId)) {
    pendingReload.delete(tabId);
    setTimeout(function () { scanTab(tabId); }, 250);
  }
});

function collectDom(tabId) {
  return new Promise(function (resolve) {
    let settled = false;
    let injecting = false;
    let timer = null;
    const finish = function (v) {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve(v);
    };
    // 内容脚本正常时直接响应；无响应（未注入 / 页面刚刷新上下文失效 / 超时）时退化为动态注入后重试
    timer = setTimeout(function () { injectAndCollect(); }, 900);
    function injectAndCollect() {
      if (injecting || settled) return;
      injecting = true;
      if (timer) { clearTimeout(timer); timer = null; }
      try {
        chrome.scripting.executeScript({ target: { tabId: tabId }, files: ['content.js'] }, function () {
          if (chrome.runtime.lastError || settled) return finish(null);
          chrome.tabs.sendMessage(tabId, { type: 'COLLECT_DOM' }, function (r) {
            finish(!chrome.runtime.lastError && r && r.ok ? sanitizeDom(r.data) : null);
          });
        });
      } catch (e) {
        finish(null);
      }
    }
    try {
      chrome.tabs.sendMessage(tabId, { type: 'COLLECT_DOM' }, function (resp) {
        if (!settled && !chrome.runtime.lastError && resp && resp.ok) return finish(sanitizeDom(resp.data));
        if (!settled) injectAndCollect();
      });
    } catch (e) {
      injectAndCollect();
    }
  });
}

function saveHistory(report) {
  if (!report) return Promise.resolve();
  const sens = report.sensitive || emptySensitive();
  if (!report.results.length && !sens.findings.length) return Promise.resolve();
  return chrome.storage.local.get('history').then(function (data) {
    const list = Array.isArray(data.history) ? data.history : [];
    const compact = {
      url: clip(report.url, 2048),
      title: clip(report.title || '', 300),
      scannedAt: report.scannedAt,
      tags: (report.architectureTags || []).slice(0, 12),
      count: report.results.length,
      results: report.results.slice(0, 40).map(function (r) {
        return {
          id: r.id, name: r.name, category: r.category,
          categories: (r.categories || []).slice(0, 3),
          version: r.version || '',
          versionFrom: r.versionFrom && r.versionFrom.source ? r.versionFrom.source : '',
          confidence: r.confidence,
          direct: r.direct !== false,
          impliedBy: r.impliedBy || '',
          color: r.color || '',
          evidence: r.evidence.slice(0, 3)
        };
      }),
      // 注意：历史记录只保存脱敏命中摘要与统计，绝不写入 report.sensitive.secrets（会话 / 令牌 / Cookie 明文值）
      sensitiveCount: sens.findings.length,
      sensitiveStats: {
        critical: sens.stats.critical || 0,
        high: sens.stats.high || 0,
        medium: sens.stats.medium || 0,
        low: sens.stats.low || 0
      },
      sensitive: sens.findings.slice(0, 16).map(function (f) {
        return {
          id: f.id, name: f.name, category: f.category, severity: f.severity,
          count: f.count, hits: (f.hits || []).slice(0, 2)
        };
      })
    };
    const next = [compact].concat(list.filter(function (x) { return x.url !== compact.url; })).slice(0, 30);
    return chrome.storage.local.set({ history: next });
  });
}

/* 纯本地扫描：不访问网络，只合并已观察到的响应头与页面只读快照。
 * 响应速度优化：
 *   1. 同一标签页的并发扫描请求合并为一次（页面 PAGE_READY 与弹窗打开同时触发时不重复采集与计算）；
 *   2. DOM 快照采集、页面探测（JS 全局变量 / CSS 选择器）与响应头读取并行执行；
 *   3. 历史记录写入不阻塞本次结果返回；
 *   4. report.timings 记录各阶段耗时（毫秒），供弹窗展示与性能排查。 */
function scanTab(tabId, precollectedDom) {
  const running = scanInFlight.get(tabId);
  if (running) return running;
  const p = scanTabInner(tabId, precollectedDom).catch(function (e) {
    return { error: '扫描失败：' + String(e && e.message || e) };
  }).then(function (res) {
    if (scanInFlight.get(tabId) === p) scanInFlight.delete(tabId);
    return res;
  });
  scanInFlight.set(tabId, p);
  return p;
}

async function scanTabInner(tabId, precollectedDom) {
  const t0 = Date.now();
  let tab;
  try {
    tab = await chrome.tabs.get(tabId);
  } catch (e) {
    return { error: '标签页不存在或已关闭', unsupported: true };
  }
  if (!isHttpUrl(tab.url)) {
    return { error: '当前页面不支持扫描，请打开 http:// 或 https:// 网站', unsupported: true };
  }

  // 并行：DOM 快照、页面 MAIN world 探测、已捕获的响应头
  const tCollect0 = Date.now();
  let dom, probe = null, hData = null;
  if (precollectedDom) {
    dom = sanitizeDom(precollectedDom);
    const parallel = await Promise.all([sGet('hdr_' + tabId), probePage(tabId)]);
    hData = parallel[0];
    probe = parallel[1];
  } else {
    const parallel = await Promise.all([collectDom(tabId), probePage(tabId), sGet('hdr_' + tabId)]);
    dom = parallel[0];
    probe = parallel[1];
    hData = parallel[2];
  }
  const tCollect = Date.now() - tCollect0;
  if (!dom || !dom.url) {
    return { error: '无法读取页面内容，请刷新页面后重试', unsupported: true };
  }
  const hasHeaders = !!(hData && hData.url === tab.url && hData.headers);

  const tTech0 = Date.now();
  const report = TechRules.evaluate({
    url: tab.url,
    headers: hasHeaders ? hData.headers : {},
    html: dom.html,
    scripts: dom.scripts,
    links: dom.links,
    metas: dom.metas,
    cookieNames: dom.cookieNames,
    globals: dom.globals,
    dom: dom.dom,
    probe: probe
  });
  const tTech = Date.now() - tTech0;
  report.probeAvailable = !!probe;

  report.title = dom.title || tab.title || '';
  report.tabId = tabId;
  report.headersMissing = !hasHeaders;

  // 敏感信息发现：仅基于已采集内容做本地匹配；findings 命中值脱敏，secrets 汇总会话 / 令牌 / Cookie 明文值（仅本机展示）
  const tSens0 = Date.now();
  try {
    report.sensitive = SensitiveRules.scan({
      url: tab.url,
      headers: hasHeaders ? hData.headers : {},
      html: dom.html,
      scripts: dom.scripts,
      links: dom.links,
      storageKeys: dom.storageKeys,
      cookies: dom.cookies,
      sessionStore: dom.sessionStore,
      localStore: dom.localStore
    });
  } catch (e) {
    report.sensitive = emptySensitive();
  }
  const tSens = Date.now() - tSens0;

  // 实际页面地址保留在 pageUrl 供缓存校验；对外展示与历史记录使用脱敏后的 URL
  report.pageUrl = tab.url;
  try {
    report.url = SensitiveRules.maskUrl(tab.url);
  } catch (e) { /* 保留原始 URL */ }
  report.timings = { collect: tCollect, tech: tTech, sensitive: tSens, total: Date.now() - t0 };

  await sSet('rep_' + tabId, report);
  // 历史记录写入不阻塞弹窗拿到扫描结果；失败不影响主流程
  try { saveHistory(report).catch(function () { /* ignore */ }); } catch (e) { /* ignore */ }

  const sens = report.sensitive || emptySensitive();
  const severe = (sens.stats.critical || 0) + (sens.stats.high || 0);
  try {
    chrome.action.setBadgeText({ tabId: tabId, text: String(Math.min(99, report.results.length + sens.findings.length)) });
    chrome.action.setBadgeBackgroundColor({ tabId: tabId, color: severe ? '#dc2626' : '#2563eb' });
  } catch (e) { /* ignore */ }

  return report;
}

/* ==================== AI 分析（仅用户手动触发，只访问用户配置的接口） ==================== */

const AI_TIMEOUT_MS = 75000;              // AI 接口超时时间
const AI_MAX_PROMPT_CHARS = 14000;        // 发送给模型的报告摘要上限
const AI_MAX_CONTENT_CHARS = 20000;       // 模型返回内容保存上限
const AI_PROVIDERS = {
  deepseek: 'DeepSeek',
  openai: 'OpenAI',
  qwen: '通义千问',
  zhipu: '智谱 GLM',
  moonshot: 'Kimi',
  ollama: 'Ollama（本机）',
  custom: '自定义接口'
};
const aiPending = new Map();              // tabId -> true，避免重复触发并发请求

function isLocalEndpoint(baseUrl) {
  return /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(String(baseUrl || ''));
}

/* 接口地址校验：必须为 https，或仅限本机的 http（如本地 Ollama），避免密钥经明文发往远端 */
function normalizeAiBaseUrl(raw) {
  const s = String(raw == null ? '' : raw).trim().replace(/\/+$/, '');
  if (!/^https?:\/\/[^\s/]+/i.test(s)) return '';
  try {
    const u = new URL(s);
    if (u.protocol === 'https:') return s;
    if (u.protocol === 'http:' && isLocalEndpoint(s)) return s;
    return '';
  } catch (e) {
    return '';
  }
}

function maskAiKey(key) {
  const s = String(key || '');
  if (!s) return '';
  if (s.length <= 8) return '••••';
  return s.slice(0, 3) + '••••' + s.slice(-4);
}

function aiConfigReady(cfg) {
  if (!cfg || typeof cfg !== 'object') return false;
  if (!cfg.baseUrl || !cfg.model) return false;
  return !!(cfg.apiKey || isLocalEndpoint(cfg.baseUrl));
}

function publicAiConfig(cfg) {
  const src = cfg && typeof cfg === 'object' ? cfg : {};
  return {
    configured: aiConfigReady(src),
    provider: AI_PROVIDERS[src.provider] ? src.provider : 'custom',
    baseUrl: src.baseUrl || '',
    model: src.model || '',
    remember: !!src.remember,
    hasKey: !!src.apiKey,
    keyPreview: maskAiKey(src.apiKey)
  };
}

async function readAiConfig() {
  const sess = await sGet('aiConfig');
  if (sess && typeof sess === 'object') return sess;
  try {
    const o = await chrome.storage.local.get('aiSavedConfig');
    return o && o.aiSavedConfig && typeof o.aiSavedConfig === 'object' ? o.aiSavedConfig : null;
  } catch (e) {
    return null;
  }
}

async function saveAiConfig(input) {
  const src = input && typeof input === 'object' ? input : {};
  const provider = AI_PROVIDERS[src.provider] ? src.provider : 'custom';
  const baseUrl = normalizeAiBaseUrl(src.baseUrl);
  if (!baseUrl) throw new Error('接口地址无效：需以 https:// 开头，或为本机地址 http://localhost / http://127.0.0.1');
  const model = clip(String(src.model == null ? '' : src.model).trim(), 120);
  if (!model) throw new Error('请填写模型名称');
  let apiKey = String(src.apiKey == null ? '' : src.apiKey).trim();
  // 留空表示沿用已保存的密钥，便于只修改模型或接口地址
  if (!apiKey) {
    const existed = await readAiConfig();
    if (existed && existed.apiKey) apiKey = existed.apiKey;
  }
  if (/[\s\r\n]/.test(apiKey)) throw new Error('API Key 格式不正确（不应包含空白字符）');
  apiKey = clip(apiKey, 400);
  if (!apiKey && !isLocalEndpoint(baseUrl)) throw new Error('请填写 API Key');
  const remember = !!src.remember;
  const cfg = { provider: provider, baseUrl: baseUrl, model: model, apiKey: apiKey, remember: remember };
  await sSet('aiConfig', cfg);
  try {
    if (remember) await chrome.storage.local.set({ aiSavedConfig: cfg });
    else await chrome.storage.local.remove('aiSavedConfig');
  } catch (e) { /* 本地持久化失败不影响本次会话使用 */ }
  return publicAiConfig(cfg);
}

async function clearAiConfig() {
  await sDel('aiConfig');
  try { await chrome.storage.local.remove('aiSavedConfig'); } catch (e) { /* ignore */ }
  return publicAiConfig(null);
}

/* 从扫描报告中提取已脱敏、限长、限字段的摘要，作为发送给 AI 的唯一内容。
 * 采用显式字段映射，绝不包含 report.sensitive.secrets（会话 / 令牌 / Cookie 明文值）、原始响应头与页面原文。 */
function buildAiReportSummary(report) {
  const src = report && typeof report === 'object' ? report : {};
  const results = Array.isArray(src.results) ? src.results.slice(0, 40) : [];
  const sens = src.sensitive && Array.isArray(src.sensitive.findings) ? src.sensitive.findings.slice(0, 30) : [];
  const stats = src.sensitive && src.sensitive.stats && typeof src.sensitive.stats === 'object' ? src.sensitive.stats : {};
  const catLabels = {};
  try {
    (TechRules.CATEGORIES || []).forEach(function (c) { catLabels[c.id] = c.label; });
  } catch (e) { /* ignore */ }
  return {
    url: clip(src.url, 500),
    title: clip(src.title, 160),
    scannedAt: src.scannedAt || null,
    architectureTags: Array.isArray(src.architectureTags) ? src.architectureTags.slice(0, 12).map(function (x) { return clip(x, 40); }) : [],
    results: results.map(function (r) {
      r = r && typeof r === 'object' ? r : {};
      return {
        name: clip(r.name, 60),
        category: clip(r.category, 30),
        categoryLabel: clip(catLabels[r.category] || r.category, 40),
        categories: Array.isArray(r.categories) ? r.categories.slice(0, 4).map(function (c) { return clip(catLabels[c] || c, 40); }) : [],
        version: clip(r.version, 24),
        inferred: r.direct === false,
        confidence: Number(r.confidence) || 0,
        evidence: Array.isArray(r.evidence) ? r.evidence.slice(0, 4).map(function (e) {
          e = e && typeof e === 'object' ? e : {};
          return { source: clip(e.source, 60), matched: clip(e.matched, 160) };
        }) : []
      };
    }),
    sensitive: {
      stats: {
        count: Number(stats.count) || 0,
        critical: Number(stats.critical) || 0,
        high: Number(stats.high) || 0,
        medium: Number(stats.medium) || 0,
        low: Number(stats.low) || 0,
        totalHits: Number(stats.totalHits) || 0
      },
      findings: sens.map(function (f) {
        f = f && typeof f === 'object' ? f : {};
        return {
          name: clip(f.name, 60),
          severity: clip(f.severity, 20),
          category: clip(f.category, 30),
          count: Number(f.count) || 0,
          description: clip(f.description, 160),
          possibleVulns: Array.isArray(f.possibleVulns) ? f.possibleVulns.slice(0, 4).map(function (v) { return clip(v, 60); }) : [],
          hits: Array.isArray(f.hits) ? f.hits.slice(0, 3).map(function (h) {
            h = h && typeof h === 'object' ? h : {};
            return { path: clip(h.location, 240), value: clip(h.value, 160) };
          }) : []
        };
      }),
      possibleVulns: (src.sensitive && Array.isArray(src.sensitive.possibleVulns) ? src.sensitive.possibleVulns : []).slice(0, 15).map(function (v) {
        v = v && typeof v === 'object' ? v : {};
        return {
          name: clip(v.name, 50),
          cwe: clip(v.cwe, 20),
          severity: clip(v.severity, 20),
          findings: Number(v.findings) || 0,
          hits: Number(v.hits) || 0,
          related: Array.isArray(v.related) ? v.related.slice(0, 4).map(function (x) { return clip(x, 40); }) : []
        };
      })
    }
  };
}

function buildAiMessages(summary) {
  const system = [
    '你是一名资深的 Web 架构与安全合规分析专家。用户会提供一份“被动只读扫描报告”的 JSON：',
    '内容来自浏览器扩展在本地对当前网页做的技术指纹识别与敏感信息特征匹配，所有敏感值均已脱敏，扩展未对目标站点发起任何额外探测。',
    '',
    '请只依据报告内容输出中文 Markdown 分析，固定包含以下四个小节：',
    '## 一、技术栈与架构判断',
    '## 二、安全风险与优先级',
    '## 三、加固与整改建议',
    '## 四、仍需人工确认的事项',
    '',
    '要求：',
    '1. 技术栈分析列出关键依据、版本号与置信度，说明可能的部署架构（如 CDN/WAF、反向代理、应用服务、前后端形态）；报告结果按 categoryLabel / categories 分类（Web 服务器、反向代理、CDN、负载均衡、托管平台、基础设施即服务（IaaS）、编程语言、Web 框架、CMS、电子商务、静态站点生成器、JavaScript 框架、JavaScript 库、用户界面（UI）框架、构建工具、数据库、标签管理器、分析工具、浏览器指纹识别、广告像素、支付处理器、架构特征等），请覆盖已识别的云厂商（IaaS）、数据库类型、静态站点生成器、标签管理器、支付处理器、具体框架技术、UI 框架、JavaScript 库与浏览器指纹识别组件；inferred 为 true 表示由其它技术推断（implies），请注明“推断”。',
    '2. 安全风险优先结合“敏感信息发现”（按 严重 > 高危 > 中危 > 低危 排序）及其中的 possibleVulns 字段（每条发现的可能漏洞，以及 sensitive.possibleVulns 汇总，含 CWE 编号与关联发现）：说明成因、可能造成或已暴露的漏洞类型与影响，并引用报告中的命中路径辅助定位；possibleVulns 是基于敏感信息特征的推断，必须注明“可能 / 推断”，不得表述为已确认存在的漏洞。',
    '3. 整改建议分“立即处理 / 短期加固 / 长期改进”，给出具体可落地的配置或开发建议。',
    '4. 只依据报告内容推断，不编造不存在的技术、组件或漏洞；证据不足时明确写“无法确认”。',
    '5. 仅提供防御与合规建议，不输出任何攻击步骤、利用代码或绕过方法。',
    '6. 不要使用 Markdown 表格；不重复完整敏感值（报告中的值已脱敏）；全文控制在 900 字以内，重点突出。'
  ].join('\n');
  let json = JSON.stringify(summary);
  if (json.length > AI_MAX_PROMPT_CHARS) json = json.slice(0, AI_MAX_PROMPT_CHARS) + '\n…（报告过长已截断）';
  return [
    { role: 'system', content: system },
    { role: 'user', content: '扫描报告 JSON：\n' + json }
  ];
}

function friendlyAiError(status, data, apiKey) {
  let detail = '';
  if (data && typeof data === 'object') {
    const e = data.error;
    if (typeof e === 'string') detail = e;
    else if (e && typeof e === 'object') detail = e.message || e.msg || e.code || '';
    if (!detail) detail = data.message || data.msg || '';
  }
  detail = clip(String(detail || '').replace(/\s+/g, ' '), 200);
  // 极端情况下服务端错误信息可能回显密钥，统一抹除
  if (apiKey && detail.indexOf(apiKey) >= 0) detail = detail.split(apiKey).join('***');
  const map = {
    400: '请求参数有误', 401: 'API Key 无效或已失效', 403: '无权限访问该模型或接口',
    404: '接口地址或模型不存在', 408: '请求超时', 413: '请求内容过长',
    429: '请求过于频繁或额度不足', 500: 'AI 服务内部错误', 502: 'AI 网关错误',
    503: 'AI 服务暂不可用', 504: 'AI 网关超时'
  };
  return (map[status] || ('请求失败（HTTP ' + status + '）')) + (detail ? '：' + detail : '');
}

async function callAiModel(cfg, summary) {
  const base = normalizeAiBaseUrl(cfg.baseUrl);
  if (!base) throw new Error('AI 接口地址无效');
  const endpoint = /\/chat\/completions$/i.test(base) ? base : base + '/chat/completions';
  const ctrl = new AbortController();
  const timer = setTimeout(function () { ctrl.abort(); }, AI_TIMEOUT_MS);
  let resp;
  try {
    const headers = { 'Content-Type': 'application/json' };
    if (cfg.apiKey) headers['Authorization'] = 'Bearer ' + cfg.apiKey;
    resp = await fetch(endpoint, {
      method: 'POST',
      headers: headers,
      body: JSON.stringify({
        model: cfg.model,
        messages: buildAiMessages(summary),
        temperature: 0.2,
        stream: false,
        max_tokens: 1800
      }),
      signal: ctrl.signal,
      credentials: 'omit',
      cache: 'no-store',
      referrerPolicy: 'no-referrer'
    });
  } catch (err) {
    if (err && err.name === 'AbortError') throw new Error('AI 接口响应超时（' + Math.round(AI_TIMEOUT_MS / 1000) + ' 秒），请稍后重试');
    throw new Error('无法连接 AI 接口，请检查网络是否可达以及接口地址是否正确');
  } finally {
    clearTimeout(timer);
  }
  let data = null;
  try { data = await resp.json(); } catch (e) { data = null; }
  if (!resp.ok) throw new Error(friendlyAiError(resp.status, data, cfg.apiKey));
  let content = '';
  try {
    const msg = data.choices[0].message;
    if (typeof msg.content === 'string') content = msg.content;
    else if (Array.isArray(msg.content)) {
      content = msg.content.map(function (p) { return p && typeof p.text === 'string' ? p.text : ''; }).join('');
    }
  } catch (e) { content = ''; }
  content = String(content || '').trim();
  if (!content) throw new Error('AI 返回内容为空，请检查模型名称或接口是否兼容 OpenAI Chat Completions');
  if (content.length > AI_MAX_CONTENT_CHARS) content = content.slice(0, AI_MAX_CONTENT_CHARS) + '\n…';
  const usage = data && data.usage && typeof data.usage === 'object' ? {
    prompt: Number(data.usage.prompt_tokens) || 0,
    completion: Number(data.usage.completion_tokens) || 0
  } : null;
  return { content: content, usage: usage, model: clip((data && data.model) || cfg.model, 80) };
}

function publicAiResult(r) {
  if (!r || typeof r !== 'object') return null;
  return {
    at: r.at || null,
    url: r.url || '',
    provider: r.provider || '',
    model: r.model || '',
    content: r.content || '',
    usage: r.usage || null
  };
}

async function handleMessage(msg, sender) {
  if (!msg || typeof msg.type !== 'string') return null;
  const tabId = msg.tabId != null ? Number(msg.tabId) : (sender && sender.tab ? sender.tab.id : null);

  switch (msg.type) {
    case 'PAGE_READY': {
      // 只接受顶层文档、http(s) 页面的一次性就绪通知
      if (!sender || !sender.tab || (sender.frameId != null && sender.frameId !== 0)) return null;
      if (!isHttpUrl(sender.tab.url)) return null;
      return scanTab(sender.tab.id, msg.data || null);
    }
    case 'GET_REPORT': {
      if (tabId == null) return { error: '缺少标签页 ID' };
      if (!msg.force) {
        const cached = await sGet('rep_' + tabId);
        let tab;
        try { tab = await chrome.tabs.get(tabId); } catch (e) { return { error: '标签页不存在或已关闭', unsupported: true }; }
        if (cached && cached.pageUrl === tab.url && !cached.headersMissing) return cached;
      }
      return scanTab(tabId);
    }
    case 'RESCAN': {
      if (tabId == null) return { error: '缺少标签页 ID' };
      return scanTab(tabId);
    }
    case 'RELOAD_SCAN': {
      if (tabId == null) return { error: '缺少标签页 ID' };
      let tab;
      try { tab = await chrome.tabs.get(tabId); } catch (e) { return { error: '标签页不存在或已关闭' }; }
      if (!isHttpUrl(tab.url)) return { error: '仅支持对 http:// 或 https:// 页面重载抓头' };
      if (!tab.active) return { error: '只能重载当前活动标签页' };

      const now = Date.now();
      const times = (reloadLog.get(tabId) || []).filter(function (t) { return now - t < RELOAD_WINDOW_MS; });
      if (times.length) {
        const wait = RELOAD_COOLDOWN_MS - (now - times[times.length - 1]);
        if (wait > 0) return { error: '操作过于频繁，请 ' + Math.ceil(wait / 1000) + ' 秒后再试' };
      }
      if (times.length >= MAX_RELOADS_PER_WINDOW) {
        return { error: '重载次数已达上限（每分钟 ' + MAX_RELOADS_PER_WINDOW + ' 次），请稍后再试' };
      }
      times.push(now);
      reloadLog.set(tabId, times);

      pendingReload.add(tabId);
      await sDel('rep_' + tabId);
      await chrome.tabs.reload(tabId);
      return { ok: true };
    }
    case 'GET_HISTORY': {
      const data = await chrome.storage.local.get('history');
      return { history: Array.isArray(data.history) ? data.history : [] };
    }
    case 'CLEAR_HISTORY': {
      await chrome.storage.local.set({ history: [] });
      return { ok: true };
    }
    case 'AI_GET_CONFIG': {
      return { config: publicAiConfig(await readAiConfig()) };
    }
    case 'AI_SAVE_CONFIG': {
      try {
        return { ok: true, config: await saveAiConfig(msg.config) };
      } catch (e) {
        return { error: String(e && e.message || e) };
      }
    }
    case 'AI_CLEAR_CONFIG': {
      return { ok: true, config: await clearAiConfig() };
    }
    case 'AI_ANALYZE': {
      if (tabId == null) return { error: '缺少标签页 ID' };
      const cfg = await readAiConfig();
      if (!aiConfigReady(cfg)) return { error: '请先填写并保存 AI 接口地址、模型与 API Key' };
      if (aiPending.has(tabId)) return { error: '当前标签页正在分析中，请稍候' };
      aiPending.set(tabId, true);
      try {
        let pageUrl = '';
        try {
          const t = await chrome.tabs.get(tabId);
          pageUrl = (t && t.url) || '';
        } catch (e) { /* ignore */ }
        const summary = buildAiReportSummary(msg.report);
        const res = await callAiModel(cfg, summary);
        const result = {
          at: Date.now(),
          url: clip(summary.url, 500),
          pageUrl: pageUrl,
          provider: cfg.provider,
          model: res.model || cfg.model,
          content: res.content,
          usage: res.usage
        };
        await sSet('ai_' + tabId, result);
        return { ok: true, result: publicAiResult(result) };
      } catch (e) {
        return { error: String(e && e.message || e) };
      } finally {
        aiPending.delete(tabId);
      }
    }
    case 'AI_GET_RESULT': {
      if (tabId == null) return { result: null };
      const cached = await sGet('ai_' + tabId);
      if (!cached || typeof cached !== 'object') return { result: null };
      try {
        const t = await chrome.tabs.get(tabId);
        if (!t || !t.url || (cached.pageUrl && cached.pageUrl !== t.url)) return { result: null };
      } catch (e) {
        return { result: null };
      }
      return { result: publicAiResult(cached) };
    }
    case 'AI_CLEAR_RESULT': {
      if (tabId != null) await sDel('ai_' + tabId);
      return { ok: true };
    }
    default:
      return null;
  }
}

chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
  handleMessage(msg, sender).then(sendResponse).catch(function (e) {
    sendResponse({ error: String(e && e.message || e) });
  });
  return true; // 异步响应
});
