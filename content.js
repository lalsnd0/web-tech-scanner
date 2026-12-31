/* 页面侧只读采集脚本
 *
 * 安全边界：
 * - 运行在扩展隔离环境（isolated world），不向页面上下文注入任何脚本；
 * - 只读取已渲染的 DOM / meta / 资源地址 / JS 全局变量是否存在 / Cookie 名称与值 /
 *   sessionStorage 与 localStorage 的键值（供弹窗本地展示会话、令牌与 Cookie 值）；
 * - 不读取表单值、不修改 DOM、不改写网络请求、不执行页面脚本；
 * - 仅顶层框架运行，且每个页面加载只主动上报一次。
 */
(function () {
  'use strict';

  // 仅顶层文档参与采集（content_scripts 已配置 all_frames:false，此处双保险）
  try {
    if (window.top !== window) return;
  } catch (e) {
    return;
  }
  if (window.__TECH_SCANNER_CONTENT_LOADED__) return;
  window.__TECH_SCANNER_CONTENT_LOADED__ = true;

  const MAX_HTML_LEN = 400000;
  const MAX_SCRIPTS = 300;
  const MAX_LINKS = 200;
  const MAX_METAS = 80;
  const MAX_COOKIE_NAMES = 60;
  const MAX_GLOBALS = 60;
  const MAX_STORAGE_KEYS = 60;
  const MAX_COOKIE_ITEMS = 60;        // 上报 Cookie 名值对上限
  const MAX_STORAGE_ITEMS = 60;       // 每个存储区上报键值对上限
  const MAX_SECRET_VALUE_LEN = 2048;  // 单个 Cookie / 存储值的上报长度上限

  // 只探测框架/运行时常用的全局标识是否存在，不读取其内容
  const GLOBAL_KEYS = [
    'React', 'ReactDOM', '__REACT_DEVTOOLS_GLOBAL_HOOK__', '_reactRootContainer',
    'Vue', '__VUE__', '__VUE_DEVTOOLS_GLOBAL_HOOK__', '$nuxt', '__NUXT', '__NUXT_DATA__',
    'angular', 'ng', 'jQuery', '$', 'echarts', 'THREE', 'Chart',
    '__NEXT_DATA__', '__NEXT_ROUTER_BASEPATH', '__INITIAL_STATE__', '__PRELOADED_STATE__',
    '__APOLLO_STATE__', '__RELAY_GLOBAL_STORE__', 'qiankun', 'singleSpa', 'microApp',
    'Drupal', 'Shopify', 'wp', '__remixContext',
    // 支付 / 标签管理 / 数据服务的常用全局标识（仅判断是否存在）
    'Stripe', 'paypal', 'dataLayer', 'gtag', 'fbq', 'utag', 'utag_data',
    '_satellite', '_paq', '_hmt', 'firebase', 'preact', 'Backbone'
  ];
  const GLOBAL_PREFIXES = ['__sveltekit_', '__NUXT', '__NEXT_', '__REACT', '__VUE'];

  function safeHas(key) {
    try {
      return (key in window) && window[key] !== undefined;
    } catch (e) {
      return false;
    }
  }

  function collectGlobals() {
    const found = [];
    GLOBAL_KEYS.forEach(function (k) {
      if (safeHas(k)) found.push(k);
    });
    try {
      Object.getOwnPropertyNames(window).forEach(function (k) {
        if (found.length >= MAX_GLOBALS) return;
        for (let i = 0; i < GLOBAL_PREFIXES.length; i++) {
          if (k.indexOf(GLOBAL_PREFIXES[i]) === 0 && found.indexOf(k) === -1) found.push(k);
        }
      });
    } catch (e) { /* ignore */ }
    return found.slice(0, MAX_GLOBALS);
  }

  function collectDomFlags(html) {
    const flags = [];
    try {
      if (document.querySelector('[ng-version]')) flags.push('has-ng-version');
      if (document.querySelector('[ng-app]')) flags.push('has-ng-app');
      // 复用已序列化的 outerHTML 判断 data-v-* 作用域样式标记，避免再次序列化 body.innerHTML
      if (html && /data-v-[0-9a-f]{6,8}/i.test(html)) flags.push('has-data-v-');

      ['root', 'app', '__next', '__nuxt', '__gatsby'].forEach(function (id) {
        const el = document.getElementById(id);
        if (!el) return;
        flags.push('root-id:' + id);
        const text = (el.textContent || '').trim();
        if (text.length === 0 && el.children.length <= 3) flags.push('empty-spa-root');
      });
    } catch (e) { /* ignore */ }
    return flags;
  }

  /* 采集 Cookie 名值对（document.cookie 中脚本可读的 Cookie；HttpOnly Cookie 由后台从 Set-Cookie 响应头补充） */
  function collectCookies() {
    const items = [];
    let names = [];
    try {
      const raw = String(document.cookie || '');
      raw.split(';').forEach(function (part) {
        const i = part.indexOf('=');
        if (i <= 0) return;
        const name = part.slice(0, i).trim().slice(0, 120);
        if (!name) return;
        if (names.indexOf(name) === -1 && names.length < MAX_COOKIE_NAMES) names.push(name);
        if (items.length < MAX_COOKIE_ITEMS) {
          items.push({ name: name, value: String(part.slice(i + 1)).trim().slice(0, MAX_SECRET_VALUE_LEN) });
        }
      });
    } catch (e) { /* Cookie 被禁用或无权限，忽略 */ }
    return { names: names, items: items };
  }

  function readStorageEntries(area) {
    const out = [];
    try {
      for (let i = 0; i < area.length && out.length < MAX_STORAGE_ITEMS; i++) {
        const key = area.key(i);
        if (key == null) continue;
        let value = '';
        try { value = String(area.getItem(key)); } catch (e) { value = ''; }
        out.push({ key: String(key).slice(0, 160), value: value.slice(0, MAX_SECRET_VALUE_LEN) });
      }
    } catch (e) { /* 存储被禁用或无权限，忽略 */ }
    return out;
  }

  /* 采集 sessionStorage / localStorage 的键值（同时保留 storageKeys 供敏感信息规则判断键名） */
  function collectStorage() {
    const local = readStorageEntries(localStorage);
    const sess = readStorageEntries(sessionStorage);
    const keys = [];
    local.forEach(function (it) { if (keys.length < MAX_STORAGE_KEYS) keys.push('local:' + it.key.slice(0, 120)); });
    sess.forEach(function (it) { if (keys.length < MAX_STORAGE_KEYS + 20) keys.push('session:' + it.key.slice(0, 120)); });
    return { keys: keys, local: local, session: sess };
  }

  function collect() {
    const scripts = [];
    const links = [];
    const metas = [];
    let html = '';

    try {
      document.querySelectorAll('script[src]').forEach(function (el) {
        if (el.src && scripts.length < MAX_SCRIPTS) scripts.push(el.src);
      });
      document.querySelectorAll('link[href]').forEach(function (el) {
        if (el.href && links.length < MAX_LINKS) links.push(el.href);
      });
      document.querySelectorAll('meta').forEach(function (el) {
        if (metas.length >= MAX_METAS) return;
        const name = el.getAttribute('name') || el.getAttribute('property') || '';
        const content = el.getAttribute('content') || '';
        if (name || content) metas.push({ name: name.slice(0, 120), content: content.slice(0, 600) });
      });
      html = document.documentElement ? document.documentElement.outerHTML : '';
    } catch (e) { /* ignore */ }

    // 补充运行时已加载的资源地址，捕获前端框架 chunk 路径（只读 performance 记录）
    // 按资源类型分流：脚本进 scripts、样式表进 links，图片/字体/接口等其它资源不收；
    // 避免样式表 URL 混进 scripts 后同时命中「脚本资源」与「链接资源」两类指纹而重复计入置信度
    try {
      performance.getEntriesByType('resource').forEach(function (entry) {
        const url = entry && entry.name;
        if (!url) return;
        const type = String(entry.initiatorType || '').toLowerCase();
        const clean = url.split(/[?#]/)[0];
        const isCss = type === 'link' || type === 'css' || /\.css$/i.test(clean);
        const isJs = !isCss && (type === 'script' || /\.(?:m?js|cjs)$/i.test(clean));
        if (isJs && scripts.length < MAX_SCRIPTS && scripts.indexOf(url) === -1) scripts.push(url);
        else if (isCss && links.length < MAX_LINKS && links.indexOf(url) === -1) links.push(url);
      });
    } catch (e) { /* ignore */ }

    // Cookie 名称与值（供技术识别、Cookie 安全属性检查与弹窗本地展示）
    const cookieInfo = collectCookies();
    const storage = collectStorage();

    return {
      url: location.href,
      title: document.title || '',
      html: html.slice(0, MAX_HTML_LEN),
      scripts: scripts.slice(0, MAX_SCRIPTS),
      links: links.slice(0, MAX_LINKS),
      metas: metas,
      cookieNames: cookieInfo.names,
      cookies: cookieInfo.items,
      globals: collectGlobals(),
      dom: collectDomFlags(html),
      storageKeys: storage.keys,
      sessionStore: storage.session,
      localStore: storage.local
    };
  }

  // 短时快照缓存：页面加载后立刻打开弹窗、或 SPA 路由刚切换时，避免重复序列化整页 HTML
  const CACHE_TTL_MS = 1500;
  let snapshot = null;
  function collectCached(force) {
    const now = Date.now();
    if (!force && snapshot && snapshot.href === location.href && (now - snapshot.at) < CACHE_TTL_MS) {
      return snapshot.data;
    }
    const data = collect();
    snapshot = { href: location.href, at: now, data: data };
    return data;
  }

  chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
    if (!msg || msg.type !== 'COLLECT_DOM') return;
    try {
      sendResponse({ ok: true, data: collectCached(msg.fresh === true) });
    } catch (e) {
      sendResponse({ ok: false, error: 'collect failed' });
    }
  });

  // 页面加载后主动上报一次（不轮询、不重复请求）；优先在浏览器空闲时执行，避免阻塞页面首屏交互。
  // 不再无限等待 load：慢资源页面（长连接 / 大图）在 DOMContentLoaded 后空闲即采集，最迟 3.5 秒兜底。
  let notified = false;
  function notifyReady() {
    if (notified) return;
    notified = true;
    const run = function () {
      setTimeout(function () {
        try {
          chrome.runtime.sendMessage({ type: 'PAGE_READY', data: collectCached(false) }, function () {
            void chrome.runtime.lastError;
          });
        } catch (e) { /* 扩展已更新或上下文失效，忽略 */ }
      }, 80);
    };
    if (typeof requestIdleCallback === 'function') {
      try { requestIdleCallback(run, { timeout: 800 }); return; } catch (e) { /* fallthrough */ }
    }
    setTimeout(run, 0);
  }
  if (document.readyState === 'complete') {
    notifyReady();
  } else {
    document.addEventListener('DOMContentLoaded', notifyReady, { once: true });
    window.addEventListener('load', notifyReady, { once: true });
    setTimeout(notifyReady, 3500);
  }
})();
