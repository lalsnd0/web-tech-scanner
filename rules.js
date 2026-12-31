/* 技术指纹识别引擎 — Wappalyzer 风格（纯本地匹配，不向任何外部服务发送数据）
 *
 * 识别模型参考 Wappalyzer：
 *   1. 技术库（technologies.js）按「指纹来源」组织：响应头、Cookie 名、meta、HTML、脚本/链接地址、url、
 *      页面 JS 全局变量（js / jsNames）、CSS 选择器（dom）、DOM 特征标记（domFlags）等；
 *   2. 同一技术可命中多个来源，按来源权重累计置信度，并从命中的正则捕获组按 version 模板提取版本号；
 *   3. implies：命中的技术会推断出其依赖技术（如 WordPress ⇒ PHP、MySQL；Next.js ⇒ React、Node.js、Webpack）；
 *   4. excludes：命中的技术排除明显冲突的技术（如 Wix ⇒ 不可能是 WordPress / Squarespace / Webflow）；
 *   5. 页面 JS 全局变量与 CSS 选择器由后台通过 chrome.scripting.executeScript 在页面 MAIN world 中
 *      执行只读探测函数获得（仅读取指定全局变量/执行 querySelector，不写入、不改动页面）。
 *
 * 本文件只做数据计算，不包含网络请求；所有输入都是调用方传入的已采集数据。
 */
(function (root) {
  'use strict';

  const DB = root.TechDB || { CATEGORIES: [], TECHNOLOGIES: {} };
  const CATEGORIES = Array.isArray(DB.CATEGORIES) ? DB.CATEGORIES : [];
  const RAW_TECHS = DB.TECHNOLOGIES && typeof DB.TECHNOLOGIES === 'object' ? DB.TECHNOLOGIES : {};
  const CAT_ORDER = {};
  CATEGORIES.forEach(function (c, i) { CAT_ORDER[c.id] = i; });

  const MAX_HTML_LEN = 400000;
  const BASE_PREFIXES = ['__NEXT_', '__NUXT', '__REACT', '__VUE', '__sveltekit_'];
  const VERSION_RE = /\\(\d)/g;

  /* 指纹来源的默认权重（可通过模式对象 { re, w } 覆盖）
   * 置信度标定（total 为命中权重之和）：
   *   单一 html 43% < 单一 url/link 60% < 单一 scriptSrc/dom/cookie 68% < 单一 header/meta/js 保底 88%
   *   任一「决定性」来源（weight >= 3，即 header / meta / JS 全局变量或带 w>=3 的强指纹）保底 88%；
   *   仅凭一个最弱的 any 指纹（0.9 → 34%）或权重 ≤1.15 的泛化特征会被剔除（< 40%）；
   *   单条 HTML 结构指纹 43%、单条 url/链接 60%、单条 script/dom/JS 全局变量名 68%、单条响应头/meta/JS 全局值保底 88%。 */
  const GROUP_WEIGHT = {
    headers: 3, meta: 3, js: 3, cookies: 2.5, scriptSrc: 2.5, dom: 2.5,
    jsNames: 2.5, domFlags: 2.5, url: 2, linkSrc: 2, html: 1.25, any: 0.9
  };
  // 版本提取的优先级（越靠前越可信）
  const MATCH_PRIORITY = ['js', 'meta', 'headers', 'cookies', 'scriptSrc', 'linkSrc', 'dom', 'url', 'domFlags', 'html', 'jsNames', 'any'];

  /* ==================== 编译技术库 ==================== */

  function toList(v) {
    if (v == null) return [];
    return Array.isArray(v) ? v : [v];
  }

  function compileRe(source) {
    try {
      return new RegExp(String(source), 'i');
    } catch (e) {
      return null;
    }
  }

  function parsePattern(item, defaultWeight) {
    if (typeof item === 'string') {
      return { re: compileRe(item), source: item, w: defaultWeight, literal: false };
    }
    if (item && typeof item === 'object' && typeof item.re === 'string') {
      return { re: compileRe(item.re), source: item.re, w: typeof item.w === 'number' ? item.w : defaultWeight, literal: false };
    }
    return null;
  }

  function pushPattern(list, group, key, item) {
    const defW = GROUP_WEIGHT[group] == null ? 1 : GROUP_WEIGHT[group];
    if (group === 'dom') {
      // DOM 选择器：直接交给页面探测函数执行 querySelector
      if (typeof item === 'string' && item.trim()) list.push({ group: group, key: '', re: null, source: item.trim(), w: defW, selector: item.trim() });
      return;
    }
    const p = parsePattern(item, defW);
    if (!p || !p.re) return;
    p.group = group;
    p.key = key || '';
    list.push(p);
  }

  function buildCompiled(id, def) {
    const patterns = [];
    MATCH_PRIORITY.forEach(function (group) {
      const raw = def[group];
      if (raw == null) return;
      if (group === 'headers' || group === 'meta' || group === 'js') {
        if (typeof raw !== 'object' || Array.isArray(raw)) return;
        Object.keys(raw).forEach(function (key) {
          // 响应头名与 meta 名不区分大小写；JS 全局变量路径区分大小写
          const k = group === 'js' ? String(key) : String(key).toLowerCase();
          toList(raw[key]).forEach(function (item) { pushPattern(patterns, group, k, item); });
        });
      } else {
        toList(raw).forEach(function (item) { pushPattern(patterns, group, '', item); });
      }
    });
    return { id: id, def: def, patterns: patterns, hasDom: patterns.some(function (p) { return p.group === 'dom'; }) };
  }

  const COMPILED = {};
  const COMPILED_LIST = [];
  Object.keys(RAW_TECHS).forEach(function (id) {
    const def = RAW_TECHS[id];
    if (!def || typeof def !== 'object') return;
    const c = buildCompiled(id, def);
    COMPILED[id] = c;
    COMPILED_LIST.push(c);
  });

  /* ==================== 页面探测规格（供 background 在 MAIN world 只读执行） ==================== */

  function splitTopLevelAlternatives(source) {
    const parts = [];
    let depth = 0, cur = '', escaped = false;
    for (let i = 0; i < source.length; i++) {
      const ch = source.charAt(i);
      if (escaped) { cur += ch; escaped = false; continue; }
      if (ch === '\\') { cur += ch; escaped = true; continue; }
      if (ch === '(') depth++;
      else if (ch === ')') depth = Math.max(0, depth - 1);
      if (ch === '|' && depth === 0) { parts.push(cur); cur = ''; continue; }
      cur += ch;
    }
    if (cur) parts.push(cur);
    return parts;
  }

  function extractGlobalsFromRegex(source) {
    const names = [], prefixes = [];
    splitTopLevelAlternatives(String(source)).forEach(function (part) {
      let s = part.trim();
      // 去掉简单分组外壳 (?:xxx)
      const grp = /^\(\?:([^()]+)\)$/.exec(s);
      if (grp) s = grp[1];
      const anchoredEnd = /\$$/.test(s);
      s = s.replace(/^\^/, '').replace(/\$$/, '');
      // 去掉非必要的转义（如 \$ → $）
      s = s.replace(/\\([A-Za-z_$])/g, '$1');
      const isIdent = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(s);
      // 未以 $ 结尾且以 _ 收尾的片段视为前缀（如 ^__sveltekit_），其余合法的为精确名称
      if (isIdent && !anchoredEnd && /_$/.test(s)) prefixes.push(s);
      else if (isIdent) names.push(s);
    });
    return { names: names, prefixes: prefixes };
  }

  function probeSpec() {
    const globals = new Set();
    const names = new Set();
    const prefixes = new Set(BASE_PREFIXES);
    const selectors = new Set();
    Object.keys(RAW_TECHS).forEach(function (id) {
      const def = RAW_TECHS[id];
      if (!def || typeof def !== 'object') return;
      if (def.js && typeof def.js === 'object' && !Array.isArray(def.js)) {
        Object.keys(def.js).forEach(function (path) { globals.add(String(path)); });
      }
      toList(def.jsNames).forEach(function (item) {
        const src = typeof item === 'string' ? item : (item && item.re);
        if (!src) return;
        const ex = extractGlobalsFromRegex(src);
        ex.names.forEach(function (n) { names.add(n); });
        ex.prefixes.forEach(function (p) { prefixes.add(p); });
      });
      toList(def.dom).forEach(function (sel) {
        if (typeof sel === 'string' && sel.trim()) selectors.add(sel.trim());
      });
    });
    return {
      globals: Array.from(globals).sort(),
      names: Array.from(names).sort(),
      prefixes: Array.from(prefixes).sort(),
      selectors: Array.from(selectors).sort()
    };
  }

  /* ==================== 输入归一化 ==================== */

  function normalize(raw) {
    raw = raw && typeof raw === 'object' ? raw : {};
    const headers = {};
    const cookieSet = new Set();

    const rawHeaders = raw.headers && typeof raw.headers === 'object' ? raw.headers : {};
    Object.keys(rawHeaders).forEach(function (k) {
      const lk = String(k).toLowerCase();
      const list = toList(rawHeaders[k]).map(function (x) { return String(x == null ? '' : x); });
      if (lk === 'set-cookie' || lk === 'cookie') {
        list.forEach(function (c) {
          const name = c.split(';')[0].split('=')[0].trim();
          if (name) cookieSet.add(name.toLowerCase());
        });
      }
      const joined = list.join('; ');
      if (!lk) return;
      headers[lk] = headers[lk] ? headers[lk] + '; ' + joined : joined;
    });
    toList(raw.cookieNames).forEach(function (n) {
      const name = String(n || '').trim().toLowerCase();
      if (name) cookieSet.add(name);
    });
    const cookies = Array.from(cookieSet);
    const allHeaders = Object.keys(headers).map(function (k) { return k + ': ' + headers[k]; }).join('\n');

    const metas = toList(raw.metas).map(function (m) {
      m = m && typeof m === 'object' ? m : {};
      return { name: String(m.name || m.property || '').toLowerCase(), content: String(m.content || '') };
    }).filter(function (m) { return m.name || m.content; });
    const metaByName = {};
    metas.forEach(function (m) {
      if (!m.name) return;
      metaByName[m.name] = metaByName[m.name] ? metaByName[m.name] + '\n' + m.content : m.content;
    });
    const metaText = metas.map(function (m) { return m.name + '=' + m.content; }).join('\n');

    const html = String(raw.html || '').slice(0, MAX_HTML_LEN);
    const scripts = toList(raw.scripts).map(String).filter(Boolean);
    const links = toList(raw.links).map(String).filter(Boolean);
    const scriptText = scripts.join('\n');
    const linkText = links.join('\n');
    const domFlags = toList(raw.dom).map(String);

    const probeGlobals = {};
    const domMatched = {};
    const probeNames = [];
    const seenNames = new Set();
    const addName = function (n) {
      const s = String(n || '');
      if (!s || seenNames.has(s)) return;
      seenNames.add(s);
      probeNames.push(s);
    };
    const probe = raw.probe && typeof raw.probe === 'object' ? raw.probe : null;
    if (probe) {
      if (probe.globals && typeof probe.globals === 'object') {
        Object.keys(probe.globals).forEach(function (path) {
          const v = probe.globals[path];
          if (v == null) return;
          probeGlobals[String(path)] = String(v).slice(0, 200);
          addName(String(path).split('.')[0]);
        });
      }
      toList(probe.names).forEach(addName);
      if (probe.selectors && typeof probe.selectors === 'object') {
        Object.keys(probe.selectors).forEach(function (sel) {
          if (probe.selectors[sel]) domMatched[sel] = true;
        });
      }
    }
    // 兼容旧输入：内容脚本（隔离环境）收集到的全局变量名作为补充
    toList(raw.globals).forEach(function (g) {
      if (typeof g === 'string') addName(g);
    });

    const url = String(raw.url || '');
    const anyText = [
      allHeaders, cookies.join(' '), metaText, html, scriptText, linkText,
      probeNames.join(' '),
      Object.keys(probeGlobals).map(function (k) { return k + '=' + probeGlobals[k]; }).join(' '),
      domFlags.join(' '), url
    ].join('\n');
    const urlParts = (function () {
      try {
        const u = new URL(url);
        return u.pathname + u.search;
      } catch (e) {
        return url;
      }
    })();

    return {
      url: url, urlParts: urlParts,
      headers: headers, allHeaders: allHeaders,
      cookies: cookies,
      html: html,
      scripts: scripts, scriptText: scriptText,
      links: links, linkText: linkText,
      metas: metas, metaByName: metaByName, metaText: metaText,
      probeGlobals: probeGlobals, probeNames: probeNames, domMatched: domMatched,
      domFlags: domFlags,
      anyText: anyText,
      hasProbe: !!probe
    };
  }

  /* ==================== 指纹匹配 ==================== */

  function testRe(re, text) {
    if (!re || text == null || text === '') return null;
    try { return re.exec(String(text)); } catch (e) { return null; }
  }

  function collapse(s, max) {
    return String(s == null ? '' : s).replace(/\s+/g, ' ').trim().slice(0, max || 120);
  }

  /* 判断 HTML 命中位置所在的上下文：标签/属性（tag）、脚本或样式（script/style）、注释（comment）或正文文本（text）。
   * 正文里的技术名（如文章提到 "Cloudflare"）证据力弱，需要降权，避免文章页误报。 */
  function htmlRegionAt(html, idx) {
    const commentOpen = html.lastIndexOf('<!--', idx);
    if (commentOpen >= 0) {
      const close = html.indexOf('-->', commentOpen + 4);
      if (close === -1 || idx < close) return 'comment';
    }
    const scriptOpen = html.lastIndexOf('<script', idx);
    if (scriptOpen >= 0) {
      const tagEnd = html.indexOf('>', scriptOpen);
      if (tagEnd !== -1 && idx > tagEnd) {
        const close = html.indexOf('</script', scriptOpen + 7);
        if (close === -1 || idx < close) return 'script';
      }
    }
    const styleOpen = html.lastIndexOf('<style', idx);
    if (styleOpen >= 0) {
      const tagEnd = html.indexOf('>', styleOpen);
      if (tagEnd !== -1 && idx > tagEnd) {
        const close = html.indexOf('</style', styleOpen + 6);
        if (close === -1 || idx < close) return 'style';
      }
    }
    const lt = html.lastIndexOf('<', idx);
    const gt = html.lastIndexOf('>', idx);
    return lt > gt ? 'tag' : 'text';
  }

  function matchPattern(p, ctx) {
    const group = p.group;
    let m = null;
    let label = '';
    let matched = '';

    if (group === 'headers') {
      if (p.key === '*' || !p.key) {
        m = testRe(p.re, ctx.allHeaders);
        label = 'HTTP 响应头';
        matched = m ? collapse(m[0]) : '';
      } else {
        const val = ctx.headers[p.key];
        if (val == null) return null;
        m = testRe(p.re, val);
        label = 'HTTP ' + p.key;
        matched = m ? collapse(m[0]) : '';
      }
    } else if (group === 'cookies') {
      for (let i = 0; i < ctx.cookies.length; i++) {
        if (p.re.test(ctx.cookies[i])) {
          m = [ctx.cookies[i]];
          label = 'Cookie 名称';
          matched = ctx.cookies[i];
          break;
        }
      }
    } else if (group === 'meta') {
      if (p.key === '*' || !p.key) {
        m = testRe(p.re, ctx.metaText);
        label = 'meta 标签';
        matched = m ? collapse(m[0]) : '';
      } else {
        const val = ctx.metaByName[p.key];
        if (val == null) return null;
        m = testRe(p.re, val);
        label = 'meta ' + p.key;
        matched = m ? collapse(m[0]) : '';
      }
    } else if (group === 'js') {
      if (!Object.prototype.hasOwnProperty.call(ctx.probeGlobals, p.key)) return null;
      const val = ctx.probeGlobals[p.key];
      // 空模式（""）表示仅判断全局变量路径是否存在
      if (p.source === '') {
        m = [p.key];
        label = 'JS 全局变量 ' + p.key;
        matched = p.key + '（存在）';
      } else {
        m = testRe(p.re, val);
        if (!m) return null;
        label = 'JS 全局变量 ' + p.key;
        matched = p.key + ' = ' + collapse(val, 80);
      }
    } else if (group === 'jsNames') {
      for (let i = 0; i < ctx.probeNames.length; i++) {
        if (p.re.test(ctx.probeNames[i])) {
          m = [ctx.probeNames[i]];
          label = 'JS 全局变量';
          matched = ctx.probeNames[i];
          break;
        }
      }
    } else if (group === 'scriptSrc') {
      for (let i = 0; i < ctx.scripts.length; i++) {
        m = testRe(p.re, ctx.scripts[i]);
        if (m) {
          label = '脚本资源';
          matched = collapse(ctx.scripts[i], 140);
          break;
        }
      }
    } else if (group === 'linkSrc') {
      for (let i = 0; i < ctx.links.length; i++) {
        m = testRe(p.re, ctx.links[i]);
        if (m) {
          label = '链接资源';
          matched = collapse(ctx.links[i], 140);
          break;
        }
      }
    } else if (group === 'dom') {
      if (!ctx.domMatched[p.selector]) return null;
      m = [p.selector];
      label = 'DOM 选择器';
      matched = p.selector;
    } else if (group === 'domFlags') {
      for (let i = 0; i < ctx.domFlags.length; i++) {
        if (p.re.test(ctx.domFlags[i])) {
          m = [ctx.domFlags[i]];
          label = 'DOM 特征';
          matched = ctx.domFlags[i];
          break;
        }
      }
    } else if (group === 'url') {
      // 同时匹配完整 URL 与去掉 hash 的路径部分；不带协议/域名的模式常见于 Wappalyzer 风格的 url 指纹
      m = testRe(p.re, ctx.url) || testRe(p.re, ctx.urlParts);
      if (!m) return null;
      label = '页面 URL';
      matched = collapse(ctx.urlParts || ctx.url, 140);
    } else if (group === 'html') {
      m = testRe(p.re, ctx.html);
      if (!m) return null;
      const region = htmlRegionAt(ctx.html, m.index);
      const matchedHtml = collapse(m[0]);
      if (region === 'text' || region === 'comment') {
        // 正文 / 注释中的命中：可能只是文章提及，权重减半（注释 0.6 倍），且不用于提取版本号
        const factor = region === 'text' ? 0.5 : 0.6;
        return {
          source: region === 'text' ? 'HTML 正文' : 'HTML 注释',
          matched: matchedHtml,
          weight: Math.max(0.4, Math.round(p.w * factor * 100) / 100),
          _match: m,
          _group: group,
          _pattern: p,
          _weak: true
        };
      }
      return {
        source: region === 'script' || region === 'style' ? 'HTML 内联资源' : 'HTML 结构',
        matched: matchedHtml,
        weight: p.w,
        _match: m,
        _group: group,
        _pattern: p
      };
    } else if (group === 'any') {
      m = testRe(p.re, ctx.anyText);
      if (!m) return null;
      // 综合特征混合了正文与其它来源，证据力较弱，也不用于提取版本号
      return {
        source: '综合特征',
        matched: collapse(m[0]),
        weight: p.w,
        _match: m,
        _group: group,
        _pattern: p,
        _weak: true
      };
    } else {
      return null;
    }

    if (!m) return null;
    return {
      source: label,
      matched: matched || collapse(m[0] || ''),
      weight: p.w,
      _match: m,
      _group: group,
      _pattern: p
    };
  }

  function versionFromTemplate(tpl, match) {
    if (!tpl || !match) return '';
    let ok = true;
    VERSION_RE.lastIndex = 0;
    const v = String(tpl).replace(VERSION_RE, function (_, d) {
      const g = match[Number(d)];
      if (g == null) { ok = false; return ''; }
      return String(g);
    });
    if (!ok) return '';
    const out = collapse(v, 24).replace(/^v(?=\d)/i, '');
    if (!out || out === tpl) return '';
    // 版本号必须以数字开头（如 1.24.0 / 3.7.1 / 2024.1），排除被误当作版本号的类名、标识符（如 btn-primary）
    if (!/^[0-9][0-9A-Za-z._+-]*$/.test(out)) return '';
    return out;
  }

  /* 置信度 = f(加权证据和)。同一来源分组内的多条命中使用递减权重（首条 100%、次条 70%、第三条 49%…），
   * 避免同一类来源的多条弱命中线性叠加把置信度抬得过高；不同来源之间仍相互印证。
   * 任一「决定性」证据（单条权重 ≥ 3，如响应头 / meta / JS 全局变量）保底 88%。 */
  function confidenceOf(evidence, hits) {
    let total = 0;
    let decisive = false;
    const byGroup = {};
    const src = Array.isArray(hits) && hits.length === evidence.length ? hits : evidence;
    src.forEach(function (h) {
      const w = typeof h.weight === 'number' ? h.weight : 0;
      if (w >= 3) decisive = true;
      // js（指定全局变量的值）与 jsNames（全局变量名是否存在）本质是同一类「JS 全局」证据，合并衰减
      const rawGroup = h._group || h.source || 'other';
      const g = rawGroup === 'jsNames' ? 'js' : rawGroup;
      if (!byGroup[g]) byGroup[g] = [];
      byGroup[g].push(w);
    });
    Object.keys(byGroup).forEach(function (g) {
      const arr = byGroup[g].sort(function (a, b) { return b - a; });
      for (let i = 0; i < arr.length; i++) total += arr[i] * Math.pow(0.7, i);
    });
    let score = Math.round(100 * (1 - Math.exp(-total / 2.2)));
    if (decisive && score < 88) score = 88;
    return Math.min(99, Math.max(20, score));
  }

  function impliedSpecs(def) {
    return toList(def && def.implies).map(function (item) {
      if (typeof item === 'string') return { id: item, version: '' };
      if (item && typeof item === 'object' && item.id) return { id: String(item.id), version: item.version ? String(item.version) : '' };
      return null;
    }).filter(Boolean);
  }

  function resultOf(id, def, version, evidence, hits, versionFrom) {
    const cats = toList(def.cats).filter(Boolean);
    return {
      id: id,
      name: def.name || id,
      category: cats[0] || 'misc',
      categories: cats.length ? cats.slice() : ['misc'],
      version: version || '',
      versionFrom: versionFrom || null,
      description: def.description || '',
      website: def.website || '',
      color: def.color || '',
      icon: def.icon || '',
      confidence: confidenceOf(evidence, hits),
      direct: true,
      impliedBy: '',
      evidence: evidence
    };
  }

  /* 通用 CDN 版本回退：当技术自带的 version 模板未命中时，从已命中的脚本 / 链接 URL 中按包名提取版本，
   * 例如 jquery@3.6.0、vue/3.3.4、bootstrap@5.3.2（覆盖 jsDelivr / unpkg / 常见包路径）。 */
  const CDN_NAME_CACHE = {};
  function cdnNamesOf(def) {
    const key = def.name || '';
    if (CDN_NAME_CACHE[key]) return CDN_NAME_CACHE[key];
    const set = new Set();
    const add = function (v) {
      const s = String(v || '').toLowerCase().replace(/\.js$/i, '').replace(/\s+/g, '').replace(/[^a-z0-9._-]/g, '');
      if (s.length >= 2 && s.length <= 32) set.add(s);
    };
    add(key);
    add(String(key).replace(/\.js$/i, ''));
    return (CDN_NAME_CACHE[key] = Array.from(set));
  }

  function fallbackVersion(def, hits) {
    if (!def || !def.version) return null;
    const names = cdnNamesOf(def);
    if (!names.length) return null;
    for (let i = 0; i < hits.length; i++) {
      const h = hits[i];
      if (h._weak) continue;
      if (h._group !== 'scriptSrc' && h._group !== 'linkSrc') continue;
      const url = String(h.matched || '');
      if (url.indexOf('@') < 0 && url.indexOf('/') < 0) continue;
      for (let n = 0; n < names.length; n++) {
        const tok = names[n].replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const re = new RegExp('(?:[/@])' + tok + '(?:@|\\/)(?:v)?(\\d+(?:\\.\\d+){1,3}(?:-[0-9A-Za-z.]+)?)(?=$|[/?#&])', 'i');
        const m = re.exec(url);
        if (m && m[1].length <= 20) return { version: m[1], hit: h };
      }
    }
    return null;
  }

  /* ==================== 主评估函数 ==================== */

  function evaluate(raw) {
    const ctx = normalize(raw);
    const map = {};
    const list = [];
    const directList = [];

    COMPILED_LIST.forEach(function (tech) {
      const def = tech.def;
      const hits = [];
      const seenHit = {};
      tech.patterns.forEach(function (p) {
        const hit = matchPattern(p, ctx);
        if (!hit) return;
        // 同一资源（脚本 / 链接地址）即使同时出现在两类列表里也只计一次；同一来源命中同一段内容
        // （例如同一个脚本 URL 同时匹配两条模式）只计一次，避免重复累加抬高置信度；
        // 但若后一条模式能从中提取版本号而先前命中的不能，则用后者替换（不增加证据条数）
        const sig = (hit._group === 'scriptSrc' || hit._group === 'linkSrc')
          ? 'res|' + hit.matched
          : hit._group + '|' + hit.matched;
        if (seenHit[sig]) {
          if (def.version && !versionFromTemplate(def.version, seenHit[sig]._match) && versionFromTemplate(def.version, hit._match)) {
            const idx = hits.indexOf(seenHit[sig]);
            if (idx >= 0) { hits[idx] = hit; seenHit[sig] = hit; }
          }
          return;
        }
        seenHit[sig] = hit;
        hits.push(hit);
      });
      if (!hits.length) return;

      // 仅由「弱证据」（HTML 正文 / 注释 / 综合特征）命中的技术不成立：文章正文提到技术名不应误报
      let hasCredible = false;
      for (let i = 0; i < hits.length; i++) {
        if (!hits[i]._weak) { hasCredible = true; break; }
      }
      if (!hasCredible) return;

      // 版本提取：按 MATCH_PRIORITY 顺序尝试版本模板；仅采用可信来源（非正文 / 注释 / 综合特征）的命中
      let version = '';
      let versionFrom = null;
      if (def.version) {
        for (let i = 0; i < hits.length; i++) {
          if (hits[i]._weak) continue;
          const v = versionFromTemplate(def.version, hits[i]._match);
          if (v) {
            version = v;
            versionFrom = { source: hits[i].source, matched: hits[i].matched };
            break;
          }
        }
        if (!version) {
          const fb = fallbackVersion(tech.def, hits);
          if (fb) {
            version = fb.version;
            versionFrom = { source: fb.hit.source, matched: fb.hit.matched };
          }
        }
      }

      const evidence = hits.map(function (h) {
        const e = { source: h.source, matched: h.matched, weight: h.weight };
        return e;
      }).sort(function (a, b) { return b.weight - a.weight; });

      const r = resultOf(tech.id, def, version, evidence, hits, versionFrom);
      map[tech.id] = r;
      list.push(r);
      directList.push(r);
    });

    // 过低置信度的弱指纹不进入结果（单条最弱指纹如 any 34%、单条 w≤1.15 的泛化特征会被剔除；
    // 单条 HTML 结构指纹 43% 保留；须在 implies 之前执行，否则弱指纹会阻止同名技术被其它技术正常推断出来）
    for (let i = directList.length - 1; i >= 0; i--) {
      const weak = directList[i];
      if (weak.confidence < 40) {
        directList.splice(i, 1);
        delete map[weak.id];
        const idx = list.indexOf(weak);
        if (idx >= 0) list.splice(idx, 1);
      }
    }

    // implies：按命中技术推断依赖技术（不动点，支持链式推断）
    const queue = directList.slice();
    const processed = new Set();
    while (queue.length) {
      const cur = queue.shift();
      if (processed.has(cur.id)) continue;
      processed.add(cur.id);
      const def = RAW_TECHS[cur.id];
      if (!def) continue;
      impliedSpecs(def).forEach(function (imp) {
        const target = RAW_TECHS[imp.id];
        if (!target) return;
        const existing = map[imp.id];
        if (existing) {
          if (!existing.version && imp.version) existing.version = imp.version;
          return;
        }
        const targetName = target.name || imp.id;
        const r = resultOf(imp.id, target, imp.version || '', [{
          source: '由 ' + cur.name + ' 推断',
          matched: cur.name + ' ⇒ ' + targetName,
          weight: 2
        }]);
        r.direct = false;
        r.impliedBy = cur.id;
        // 推断项置信度 = 来源置信度 × 0.9（向下取整，最低 40、最高 92），始终明显低于其来源
        r.confidence = Math.min(92, Math.max(40, Math.round(cur.confidence * 0.9)));
        map[imp.id] = r;
        list.push(r);
        queue.push(r);
      });
    }

    // excludes：直接命中的技术排除明确冲突的技术（excludes 仅用于互斥关系，如 Wix ⇒ 不可能是 WordPress）
    // 仅当被排除项是推断项、或置信度不高于排除方时才排除；避免一个弱证据技术把高置信的冲突技术删掉
    directList.forEach(function (a) {
      const def = RAW_TECHS[a.id];
      if (!def || map[a.id] !== a) return;
      toList(def.excludes).forEach(function (ex) {
        const exId = typeof ex === 'string' ? ex : (ex && ex.id);
        if (!exId || exId === a.id) return;
        const t = map[exId];
        if (!t) return;
        if (t.direct && t.confidence > a.confidence) return;
        delete map[exId];
        const idx = list.indexOf(t);
        if (idx >= 0) list.splice(idx, 1);
      });
    });

    // 被排除技术的推断项若没有其它来源支撑，一并清理（避免孤立的推断结果）
    let changed = true;
    while (changed) {
      changed = false;
      for (let i = list.length - 1; i >= 0; i--) {
        const r = list[i];
        if (r.direct === false && r.impliedBy && !map[r.impliedBy]) {
          delete map[r.id];
          list.splice(i, 1);
          changed = true;
        }
      }
    }

    list.sort(function (a, b) {
      const ca = CAT_ORDER[a.category] == null ? 999 : CAT_ORDER[a.category];
      const cb = CAT_ORDER[b.category] == null ? 999 : CAT_ORDER[b.category];
      if (ca !== cb) return ca - cb;
      if (a.direct !== b.direct) return a.direct ? -1 : 1;
      if (b.confidence !== a.confidence) return b.confidence - a.confidence;
      return String(a.name).localeCompare(String(b.name));
    });

    // 架构摘要标签（推断项不参与，避免把推断当作确定结论）
    const directById = {};
    directList.forEach(function (r) { if (map[r.id] === r) directById[r.id] = r; });
    const inCat = function (cats, minConf, directOnly) {
      const arr = cats.split(',');
      return list.filter(function (r) {
        if (directOnly !== false && !r.direct) return false;
        if (r.confidence < (minConf || 0)) return false;
        for (let i = 0; i < r.categories.length; i++) {
          if (arr.indexOf(r.categories[i]) >= 0) return true;
        }
        return false;
      }).sort(function (a, b) { return b.confidence - a.confidence; });
    };

    const tags = [];
    const has = function (id) { return !!directById[id]; };
    if (has('arch-cdn') || has('cloudflare') || has('akamai') || has('fastly') || has('cloudfront')) tags.push('CDN / 边缘加速');
    else if (has('nginx') || has('haproxy') || has('envoy') || has('traefik') || has('kong')) tags.push('反向代理');

    if (has('arch-ssr')) tags.push('SSR 服务端渲染');
    else if (has('arch-spa')) tags.push('SPA 单页应用');
    else if (has('arch-jamstack')) tags.push('静态站点 / Jamstack');
    else if (has('arch-cms')) tags.push('CMS 模板渲染');
    else if (has('php') || has('java') || has('dotnet') || has('python') || has('ruby')) tags.push('服务端动态渲染');

    const lang = inCat('programming-languages', 0, true)[0];
    if (lang) tags.push(lang.name);

    const topFramework = inCat('web-frameworks', 80, true)[0];
    if (topFramework) tags.push(topFramework.name);

    const topSsg = inCat('ssg', 80, true)[0];
    if (topSsg) tags.push(topSsg.name);

    const topDb = inCat('databases', 85, false)[0];
    if (topDb) tags.push('数据库 · ' + topDb.name);

    const topPay = inCat('payment-processors', 80, true)[0];
    if (topPay) tags.push('支付 · ' + topPay.name);

    const topTag = inCat('tag-managers,analytics', 88, true)[0];
    if (topTag) tags.push('标签管理 · ' + topTag.name);

    const topServer = inCat('web-servers,cdn,proxies,load-balancers', 0, true)[0];
    if (topServer) tags.push(topServer.name);

    const directCount = list.filter(function (r) { return r.direct; }).length;
    const techCount = Object.keys(RAW_TECHS).length;
    return {
      scannedAt: Date.now(),
      url: raw.url || '',
      headers: ctx.headers,
      results: list,
      architectureTags: tags,
      stats: {
        ruleCount: techCount,
        techCount: techCount,
        categoryCount: CATEGORIES.length,
        hitCount: list.length,
        directCount: directCount,
        impliedCount: list.length - directCount,
        headerCount: Object.keys(ctx.headers).length,
        cookieCount: ctx.cookies.length
      }
    };
  }

  /* 兼容旧接口：RULES 视图（供弹窗等读取技术元信息） */
  const RULES = COMPILED_LIST.map(function (c) {
    const d = c.def;
    const cats = toList(d.cats).filter(Boolean);
    return {
      id: c.id,
      name: d.name || c.id,
      category: cats[0] || 'misc',
      categories: cats.length ? cats.slice() : ['misc'],
      description: d.description || '',
      website: d.website || '',
      color: d.color || '',
      icon: d.icon || '',
      implies: toList(d.implies),
      excludes: toList(d.excludes),
      isCustom: false
    };
  });
  const RULE_MAP = {};
  RULES.forEach(function (r) { RULE_MAP[r.id] = r; });

  root.TechRules = {
    CATEGORIES: CATEGORIES,
    TECHNOLOGIES: RAW_TECHS,
    RULES: RULES,
    getTech: function (id) { return RULE_MAP[id] || null; },
    probeSpec: probeSpec,
    evaluate: evaluate,
    _internal: { normalize: normalize, extractGlobalsFromRegex: extractGlobalsFromRegex, confidenceOf: confidenceOf, htmlRegionAt: htmlRegionAt }
  };
})(typeof globalThis !== 'undefined' ? globalThis : self);
