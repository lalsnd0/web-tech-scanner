/* 弹窗交互与结果展示
 * 安全约定：所有来自页面的数据（标题、URL、响应头、证据片段、敏感信息命中、Cookie / 会话 / 令牌值）
 * 一律通过 textContent 写入 DOM，不使用 innerHTML 拼接，避免站点内容注入弹窗。
 * 隐私约定：会话 / 令牌 / Cookie 明文值仅在本弹窗本地展示（可一键隐藏）；
 * 其余敏感命中值在后台扫描阶段已完成脱敏；AI 分析、历史记录与“复制报告”仅使用脱敏值。
 */
(function () {
  'use strict';

  const $ = function (id) { return document.getElementById(id); };
  let currentReport = null;
  let viewingHistory = false;
  let techFilter = '';          // 技术栈面板的筛选关键词
  let expandedTech = '';       // 当前展开详情的技术 id
  let lastRenderedUrl = '';    // 用于在切换页面时重置筛选/展开状态
  let secretsVisible = true;   // 会话 / 令牌 / Cookie 值是否明文展示（点击「隐藏值」可切换为脱敏显示）
  let activeTabName = 'overview';  // 当前页签：仅渲染当前页签，其余页签在切换时按需渲染（懒渲染提速）
  let currentError = '';
  const dirtyTabs = { overview: true, evidence: true, headers: true, secrets: true, sensitive: true, ai: true, history: true };

  /* ==================== AI 分析状态（仅保存界面状态，密钥由后台保管且不回显） ==================== */
  const AI_PROVIDERS = [
    { id: 'deepseek', label: 'DeepSeek', baseUrl: 'https://api.deepseek.com/v1', model: 'deepseek-chat' },
    { id: 'openai', label: 'OpenAI', baseUrl: 'https://api.openai.com/v1', model: 'gpt-4o-mini' },
    { id: 'qwen', label: '通义千问（阿里云百炼）', baseUrl: 'https://dashscope.aliyuncs.com/compatible-mode/v1', model: 'qwen-plus' },
    { id: 'zhipu', label: '智谱 GLM', baseUrl: 'https://open.bigmodel.cn/api/paas/v4', model: 'glm-4-flash' },
    { id: 'moonshot', label: 'Kimi（Moonshot）', baseUrl: 'https://api.moonshot.cn/v1', model: 'moonshot-v1-8k' },
    { id: 'ollama', label: 'Ollama（本机）', baseUrl: 'http://localhost:11434/v1', model: 'qwen2.5:7b' },
    { id: 'custom', label: '自定义（OpenAI 兼容接口）', baseUrl: '', model: '' }
  ];
  const EMPTY_AI_CONFIG = { configured: false, provider: 'deepseek', baseUrl: '', model: '', remember: false, hasKey: false, keyPreview: '' };
  let aiConfig = null;      // 后台返回的公开配置（不含 API Key 明文）
  let aiResult = null;      // 当前标签页最近一次 AI 分析结果
  let aiLoading = false;    // 是否分析中
  let aiError = '';         // 错误提示
  let aiEditing = false;    // 是否展示配置表单
  let aiDraft = null;       // 表单草稿（服务商、接口、模型、记住密钥）

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  /* 轻量 DOM 构建器：子节点为字符串/数字时自动走 textContent，天然防注入 */
  function h(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        const v = attrs[k];
        if (v == null) return;
        if (k === 'class') node.className = v;
        else if (k === 'text') node.textContent = String(v);
        else if (k === 'style') node.style.cssText = v; // 仅由内部常量与数值拼接
        else node.setAttribute(k, String(v));
      });
    }
    append(node, children);
    return node;
  }

  function append(node, children) {
    if (children == null) return;
    if (!Array.isArray(children)) children = [children];
    children.forEach(function (c) {
      if (c == null || c === false) return;
      if (Array.isArray(c)) append(node, c);
      else if (c instanceof Node) node.appendChild(c);
      else node.appendChild(document.createTextNode(String(c)));
    });
  }

  function send(msg) {
    return new Promise(function (resolve) {
      try {
        chrome.runtime.sendMessage(msg, function (resp) {
          resolve(resp);
        });
      } catch (e) {
        resolve({ error: '扩展后台暂不可用，请重新打开弹窗' });
      }
    });
  }

  function activeTab() {
    return new Promise(function (resolve) {
      chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
        resolve(tabs && tabs[0] ? tabs[0] : null);
      });
    });
  }

  // 预建映射表：避免渲染 / 筛选时反复遍历数组查找分类与严重级
  const CAT_MAP = {};
  (TechRules.CATEGORIES || []).forEach(function (c) { CAT_MAP[c.id] = c; });
  const CAT_MISC = { id: 'misc', label: '其他', short: '其他', wapp: 'Miscellaneous', color: '#64748b', bg: '#f1f5f9' };
  const SEV_MAP = {};
  (SensitiveRules.SEVERITIES || []).forEach(function (s) { SEV_MAP[s.id] = s; });
  const SEV_FALLBACK = { id: 'low', label: '低危', color: '#475569', bg: '#f1f5f9', border: '#e2e8f0', rank: 3 };
  const SENS_CAT_MAP = {};
  (SensitiveRules.CATEGORIES || []).forEach(function (c) { SENS_CAT_MAP[c.id] = c; });
  const SENS_CAT_FALLBACK = { id: 'misc', label: '其他', color: '#64748b', bg: '#f1f5f9' };
  const PROVIDER_MAP = {};
  AI_PROVIDERS.forEach(function (p) { PROVIDER_MAP[p.id] = p; });

  function categoryOf(id) {
    return CAT_MAP[id] || (id === 'misc' ? CAT_MISC : { id: id, label: id, short: id, color: '#64748b', bg: '#f1f5f9' });
  }

  function techMeta(id) {
    if (!id) return null;
    if (typeof TechRules.getTech === 'function') return TechRules.getTech(id);
    return (TechRules.RULES || []).filter(function (x) { return x.id === id; })[0] || null;
  }

  function techDescription(item) {
    if (item.description) return item.description;
    const rule = techMeta(item.id);
    return rule ? rule.description : '';
  }

  function techColor(item, cat) {
    const rule = techMeta(item.id);
    return item.color || (rule && rule.color) || (cat && cat.color) || '#64748b';
  }

  /* 技术图标：Wappalyzer 风格彩色方形图标；本扩展不加载外部图片，用品牌色 + 字母组合徽标代替 */
  function monogram(name) {
    const s = String(name || '').trim();
    if (!s) return '?';
    if (/^[A-Z0-9]{2,4}$/.test(s)) return s; // PHP、IIS、NS 等全大写短名直接保留
    // 点号不视为分词（Node.js → No、Next.js → Ne，避免两个 .js 项目都缩写成 NJ）
    const words = s.replace(/[^A-Za-z0-9\u4e00-\u9fa5.]+/g, ' ').trim().split(/\s+/).filter(Boolean);
    if (!words.length) return s.slice(0, 1).toUpperCase();
    const first = words[0];
    if (!/^[A-Za-z0-9]/.test(first)) return first.slice(0, 1);
    if (words.length >= 2 && /^[A-Za-z0-9]/.test(words[1])) {
      return (first.charAt(0) + words[1].charAt(0)).toUpperCase();
    }
    return first.charAt(0).toUpperCase() + (first.charAt(1) || '').toLowerCase();
  }

  function techIcon(item, color, extraClass) {
    return h('span', {
      class: 'tech-icon' + (extraClass ? ' ' + extraClass : ''),
      style: 'background:' + color,
      'aria-hidden': 'true',
      text: item.icon || monogram(item.name)
    });
  }

  function severityOf(id) {
    return SEV_MAP[id] || SEV_FALLBACK;
  }

  function sensCategoryOf(id) {
    return SENS_CAT_MAP[id] || (id ? { id: id, label: '其他', color: '#64748b', bg: '#f1f5f9' } : SENS_CAT_FALLBACK);
  }

  /* 置信度等级：高（≥85%）/ 中（60–84%）/ 低（<60%），与识别引擎的权重标定保持一致 */
  function confLevel(c) {
    const n = Number(c) || 0;
    if (n >= 85) return { key: 'high', label: '高', hint: '高置信度（≥85%）' };
    if (n >= 60) return { key: 'mid', label: '中', hint: '中等置信度（60–84%）' };
    return { key: 'low', label: '低', hint: '低置信度（<60%）' };
  }

  function computeSensStats(findings) {
    const stats = { count: 0, critical: 0, high: 0, medium: 0, low: 0, totalHits: 0 };
    (findings || []).forEach(function (f) {
      stats.count++;
      if (stats[f.severity] != null) stats[f.severity]++;
      stats.totalHits += (f.count || 1);
    });
    return stats;
  }

  function sensFindingsOf(r) {
    return (r && r.sensitive && r.sensitive.findings) || [];
  }

  function fmtTime(ts) {
    const d = new Date(ts);
    const p = function (n) { return String(n).padStart(2, '0'); };
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
  }

  function confClass(c) { return c >= 85 ? 'high' : c >= 60 ? 'mid' : ''; }

  function emptyState(icon, title, sub) {
    return h('div', { class: 'empty-state' }, [
      h('div', { class: 'empty-icon', text: icon }),
      h('div', { text: title }),
      sub ? h('div', { style: 'margin-top:4px;font-size:11px;color:#94a3b8', text: sub }) : null
    ]);
  }

  function buildTechDetail(item, cat) {
    const desc = techDescription(item);
    const meta = techMeta(item.id) || {};
    const color = techColor(item, cat);
    const box = h('div', { class: 'tech-detail' });
    if (desc) box.appendChild(h('div', { class: 'tech-detail-desc', text: desc }));

    const rows = [];
    const cats = (item.categories && item.categories.length ? item.categories : [item.category]);
    rows.push(h('div', { class: 'td-row' }, [
      h('span', { class: 'td-k', text: '分类' }),
      h('span', { class: 'td-v', text: cats.map(function (id) {
        const c = categoryOf(id);
        return c.label + (c.wapp ? '（' + c.wapp + '）' : '');
      }).join('、') })
    ]));
    if (item.version) {
      rows.push(h('div', { class: 'td-row' }, [
        h('span', { class: 'td-k', text: '版本' }),
        h('span', { class: 'td-v' }, [h('span', { class: 'ver-pill', text: 'v' + item.version })])
      ]));
      const vf = item.versionFrom;
      const vfSource = typeof vf === 'string' ? vf : (vf && vf.source ? vf.source : '');
      const vfMatched = vf && typeof vf === 'object' && vf.matched ? vf.matched : '';
      if (vfSource) {
        rows.push(h('div', { class: 'td-row' }, [
          h('span', { class: 'td-k', text: '版本依据' }),
          h('span', { class: 'td-v td-v-ver', text: vfSource + (vfMatched ? ' · ' + vfMatched : '') })
        ]));
      }
    }
    const lv = confLevel(item.confidence);
    rows.push(h('div', { class: 'td-row' }, [
      h('span', { class: 'td-k', text: '置信度' }),
      h('div', { class: 'td-conf-body' }, [
        h('span', { class: 'conf-track td-track' }, [
          h('span', { class: 'conf-fill', style: 'width:' + item.confidence + '%;background:' + color })
        ]),
        h('span', { class: 'td-conf-num', text: item.confidence + '%' }),
        h('span', { class: 'conf-level ' + lv.key, title: lv.hint, text: lv.label })
      ])
    ]));
    if (item.direct === false) {
      const from = techMeta(item.impliedBy);
      rows.push(h('div', { class: 'td-row' }, [
        h('span', { class: 'td-k', text: '来源' }),
        h('span', { class: 'td-v' }, [
          h('span', { class: 'implied-pill', text: '推断' }),
          ' 由 ' + (from ? from.name : (item.impliedBy || '其它技术')) + ' 推断得出'
        ])
      ]));
    }
    const site = String(item.website || meta.website || '').trim();
    if (/^https?:\/\//i.test(site)) {
      rows.push(h('div', { class: 'td-row' }, [
        h('span', { class: 'td-k', text: '官网' }),
        h('a', {
          class: 'td-link', href: site, target: '_blank', rel: 'noopener noreferrer',
          text: site.replace(/^https?:\/\//i, '').replace(/\/$/, '')
        }),
      ]));
    }
    box.appendChild(h('div', { class: 'td-grid' }, rows));

    const evs = item.evidence || [];
    box.appendChild(h('div', { class: 'td-ev-head', text: '证据链（' + evs.length + ' 条）' }));
    evs.forEach(function (ev) {
      box.appendChild(h('div', { class: 'td-ev' }, [
        h('span', { class: 'td-ev-src', text: ev.source || '' }),
        h('span', { class: 'td-ev-match', text: ev.matched || '' })
      ]));
    });
    return box;
  }

  function buildTechRow(item, cat, redraw) {
    const open = expandedTech === item.id;
    const color = techColor(item, cat);
    const desc = techDescription(item);
    const lv = confLevel(item.confidence);
    const row = h('div', {
      class: 'tech-item' + (open ? ' open' : ''),
      role: 'button', tabindex: '0', 'aria-expanded': open ? 'true' : 'false'
    });
    row.appendChild(h('div', { class: 'tech-item-head' }, [
      techIcon(item, color, 'tech-icon-sm'),
      h('div', { class: 'tech-main' }, [
        h('div', { class: 'tech-name-line' }, [
          h('span', { class: 'tech-name', text: item.name }),
          item.version ? h('span', { class: 'ver-pill', text: 'v' + item.version }) : null,
          item.direct === false ? h('span', { class: 'implied-pill', text: '推断' }) : null
        ]),
        desc ? h('div', { class: 'tech-sub', text: desc }) : null
      ]),
      h('span', { class: 'tech-conf ' + lv.key, title: '置信度 ' + lv.hint, text: item.confidence + '%' }),
      h('span', { class: 'tech-chevron', text: open ? '▾' : '▸' })
    ]));
    if (open) row.appendChild(buildTechDetail(item, cat));
    const toggle = function () {
      expandedTech = open ? '' : item.id;
      redraw();
    };
    row.addEventListener('click', function (e) {
      // 详情里的官网外链保持正常跳转，不触发折叠
      if (e && e.target && typeof e.target.closest === 'function' && e.target.closest('a')) return;
      toggle();
    });
    row.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); }
    });
    return row;
  }

  /* 预计算每条技术的检索文本，筛选时无需重复拼接与查找分类 */
  function searchBlobOf(item, cat) {
    const parts = [item.name, item.version || '', cat.label, cat.wapp || '', techDescription(item)];
    (item.categories && item.categories.length ? item.categories : [item.category]).forEach(function (id) {
      const c = categoryOf(id);
      parts.push(c.label, c.wapp || '');
    });
    return parts.join(' ').toLowerCase();
  }

  function renderOverview(r) {
    const panel = $('panel-overview');
    clear(panel);
    const results = r.results || [];
    const sens = sensFindingsOf(r);

    if (sens.length) {
      const stats = computeSensStats(sens);
      const summary = ['critical', 'high', 'medium', 'low']
        .filter(function (k) { return stats[k] > 0; })
        .map(function (k) { return severityOf(k).label + ' ' + stats[k]; })
        .join(' · ');
      const banner = h('div', { class: 'sens-banner', role: 'button', tabindex: '0' }, [
        h('span', { class: 'sens-banner-icon', text: '⚠' }),
        h('div', { class: 'sens-banner-main' }, [
          h('div', { class: 'sens-banner-title', text: '发现 ' + sens.length + ' 类敏感信息（共 ' + stats.totalHits + ' 处）' }),
          h('div', { class: 'sens-banner-sub', text: summary + ' · 点击查看详情' })
        ])
      ]);
      const go = function () { switchTab('sensitive'); };
      banner.addEventListener('click', go);
      banner.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); }
      });
      panel.appendChild(banner);
    }

    if (!results.length) {
      panel.appendChild(emptyState('◎', '未识别到明显技术指纹', '可点击右上角 ⟳ 重载并抓取响应头'));
      return;
    }

    const impliedCount = results.filter(function (x) { return x.direct === false; }).length;
    const prepared = results.map(function (item) {
      const cat = categoryOf(item.category);
      return { item: item, cat: cat, blob: searchBlobOf(item, cat) };
    });
    const byCat = {};
    prepared.forEach(function (row) {
      const key = row.cat.id;
      if (!byCat[key]) byCat[key] = [];
      byCat[key].push(row);
    });
    const knownCat = {};
    (TechRules.CATEGORIES || []).forEach(function (c) { knownCat[c.id] = true; });

    const searchInput = h('input', {
      id: 'techSearch', class: 'tech-search', type: 'search',
      placeholder: '筛选技术或分类…', spellcheck: 'false', autocomplete: 'off',
      'aria-label': '筛选技术或分类'
    });
    searchInput.value = techFilter;
    const countEl = h('span', { class: 'tech-count' });
    const listBox = h('div', { class: 'tech-list' });
    panel.appendChild(h('div', { class: 'tech-toolbar' }, [
      h('div', { class: 'tech-search-wrap' }, [
        h('span', { class: 'tech-search-icon', text: '⌕' }),
        searchInput
      ]),
      countEl
    ]));
    panel.appendChild(listBox);

    const draw = function () {
      clear(listBox);
      const kw = techFilter.trim().toLowerCase();
      const frag = document.createDocumentFragment();
      let shown = 0;
      const appendSection = function (cat, rows) {
        if (!rows.length) return;
        shown += rows.length;
        const section = h('div', { class: 'cat-section' }, [
          h('div', { class: 'cat-head' }, [
            h('span', { class: 'cat-dot', style: 'background:' + cat.color }),
            h('span', { class: 'cat-name', text: cat.label }),
            cat.wapp ? h('span', { class: 'cat-wapp', text: cat.wapp }) : null,
            h('span', { class: 'cat-count', text: rows.length + ' 项' })
          ])
        ]);
        rows.forEach(function (row) { section.appendChild(buildTechRow(row.item, cat, draw)); });
        frag.appendChild(section);
      };
      (TechRules.CATEGORIES || []).forEach(function (cat) {
        const rows = (byCat[cat.id] || []).filter(function (row) { return !kw || row.blob.indexOf(kw) >= 0; });
        appendSection(cat, rows);
      });
      const others = prepared.filter(function (row) {
        return !knownCat[row.cat.id] && (!kw || row.blob.indexOf(kw) >= 0);
      });
      appendSection(CAT_MISC, others);
      listBox.appendChild(frag);
      countEl.textContent = (kw ? '匹配 ' + shown + ' / ' : '') + results.length + ' 项' +
        (impliedCount ? ' · 推断 ' + impliedCount : '');
      if (!shown) listBox.appendChild(emptyState('∅', '没有匹配的技术', '尝试其它关键词，或清空筛选条件'));
    };

    // 输入防抖：避免每次按键都重建整个列表
    let searchTimer = null;
    searchInput.addEventListener('input', function () {
      techFilter = searchInput.value || '';
      if (searchTimer) clearTimeout(searchTimer);
      searchTimer = setTimeout(draw, 55);
    });
    draw();
  }

  /* ==================== 会话 / 令牌 / Cookie 明文值展示 ==================== */

  const SECRET_KIND_LABELS = {
    jwt: 'JWT', bearer: 'Bearer', token: '令牌', session: '会话',
    auth: '鉴权', csrf: 'CSRF', key: '密钥'
  };

  function maskSecretValue(v) {
    const s = String(v == null ? '' : v);
    if (!s) return '（空值）';
    if (s.length <= 10) return s.slice(0, 2) + '••••';
    return s.slice(0, 4) + '••••' + s.slice(-4);
  }

  function secretShownValue(v) {
    const s = String(v == null ? '' : v);
    if (!secretsVisible) return maskSecretValue(s);
    return s === '' ? '（空值）' : s;
  }

  function buildCopyBtn(text) {
    const btn = h('button', { type: 'button', class: 'secret-copy', text: '复制' });
    btn.addEventListener('click', function (e) {
      if (e && e.stopPropagation) e.stopPropagation();
      copyText(String(text == null ? '' : text)).then(function (ok) {
        btn.textContent = ok ? '已复制 ✓' : '复制失败';
        setTimeout(function () { btn.textContent = '复制'; }, 1200);
      });
    });
    return btn;
  }

  function buildSecretRow(opts) {
    const tags = opts.tags || [];
    return h('div', { class: 'secret-row' }, [
      h('div', { class: 'secret-row-head' }, [
        h('span', { class: 'secret-key', text: opts.key }),
        tags.map(function (t) {
          return h('span', { class: 'secret-tag' + (t.cls ? ' ' + t.cls : ''), text: t.text });
        }),
        h('span', { class: 'secret-flex' }),
        buildCopyBtn(opts.value)
      ]),
      h('code', { class: 'secret-value' + (secretsVisible ? '' : ' masked'), text: secretShownValue(opts.value) }),
      opts.note ? h('div', { class: 'secret-row-note', text: opts.note }) : null
    ]);
  }

  function buildSecretGroup(title, hint, rows) {
    if (!rows.length) return null;
    return h('div', { class: 'secret-group' }, [
      h('div', { class: 'secret-group-head' }, [
        h('span', { class: 'secret-group-title', text: title }),
        h('span', { class: 'secret-group-count', text: rows.length + ' 项' }),
        hint ? h('span', { class: 'secret-group-hint', text: hint }) : null
      ])
    ].concat(rows));
  }

  /* 会话 / 令牌 / Cookie 明文值（独立「会话凭证」页签）：Cookie → sessionStorage → localStorage（疑似项）→ 令牌 Token */
  function renderSecrets(r) {
    const panel = $('panel-secrets');
    if (!panel) return;
    clear(panel);
    const sec = r && r.sensitive && r.sensitive.secrets;
    if (!sec || typeof sec !== 'object') {
      if (viewingHistory) {
        panel.appendChild(h('div', { class: 'secrets-card secrets-plain' }, [
          h('div', { class: 'secrets-plain-text', text: '历史记录仅保存脱敏摘要，不包含会话 / 令牌 / Cookie 明文值；重新扫描当前页面即可查看。' })
        ]));
      } else {
        panel.appendChild(emptyState('◎', '暂无会话 / 令牌 / Cookie 数据', '读取当前页面可访问的 Cookie、sessionStorage / localStorage 与页面中的令牌'));
      }
      return;
    }
    const cookies = Array.isArray(sec.cookies) ? sec.cookies : [];
    const session = Array.isArray(sec.session) ? sec.session : [];
    const local = Array.isArray(sec.local) ? sec.local : [];
    const tokens = Array.isArray(sec.tokens) ? sec.tokens : [];
    const counts = sec.counts && typeof sec.counts === 'object' ? sec.counts : { localTotal: local.length };
    const total = cookies.length + session.length + local.length + tokens.length;

    const toggleBtn = h('button', {
      type: 'button', class: 'secret-toggle',
      text: secretsVisible ? '隐藏值' : '显示值',
      title: secretsVisible ? '切换为脱敏显示' : '显示明文值'
    });
    toggleBtn.addEventListener('click', function () {
      secretsVisible = !secretsVisible;
      renderSecrets(currentReport || r);
    });

    const card = h('div', { class: 'secrets-card' }, [
      h('div', { class: 'secrets-head' }, [
        h('span', { class: 'secrets-title', text: '会话 / 令牌 / Cookie 值' }),
        h('span', {
          class: 'secrets-count',
          text: total
            ? ('Cookie ' + cookies.length + ' · 会话 ' + session.length + ' · 本地 ' + local.length + ' · 令牌 ' + tokens.length)
            : '0 项'
        }),
        toggleBtn
      ]),
      h('div', { class: 'secrets-note', text: '明文仅在本机弹窗展示（保存在扩展内存）；AI 分析、历史记录与「复制报告」保持脱敏。' })
    ]);

    if (!total) {
      card.appendChild(h('div', { class: 'secrets-empty', text: '当前页面未读取到 Cookie、会话存储或令牌值。' }));
      panel.appendChild(card);
      return;
    }

    const cookieRows = cookies.map(function (c) {
      const tags = [];
      if (c.sessionCookie) tags.push({ text: '会话 Cookie', cls: 'tag-session' });
      if (c.kind && SECRET_KIND_LABELS[c.kind]) tags.push({ text: SECRET_KIND_LABELS[c.kind], cls: 'tag-token' });
      if (c.httpOnly) tags.push({ text: 'HttpOnly', cls: 'tag-http' });
      if (c.secure) tags.push({ text: 'Secure', cls: 'tag-http' });
      if (c.sameSite) tags.push({ text: 'SameSite=' + c.sameSite, cls: 'tag-http' });
      const srcBits = [];
      if (c.source) srcBits.push(c.source);
      if (c.path) srcBits.push('Path=' + c.path);
      if (c.domain) srcBits.push('Domain=' + c.domain);
      return buildSecretRow({ key: c.name, tags: tags, value: c.value, note: srcBits.join(' · ') });
    });

    const sessionRows = session.map(function (it) {
      const tags = [];
      if (it.kind && SECRET_KIND_LABELS[it.kind]) tags.push({ text: SECRET_KIND_LABELS[it.kind], cls: 'tag-token' });
      return buildSecretRow({
        key: it.key, tags: tags, value: it.value,
        note: it.truncated ? '值较长，仅展示前 2048 个字符' : ''
      });
    });

    const localRows = local.map(function (it) {
      const tags = [];
      if (it.kind && SECRET_KIND_LABELS[it.kind]) tags.push({ text: SECRET_KIND_LABELS[it.kind], cls: 'tag-token' });
      return buildSecretRow({
        key: it.key, tags: tags, value: it.value,
        note: it.truncated ? '值较长，仅展示前 2048 个字符' : ''
      });
    });

    const tokenRows = tokens.map(function (t) {
      const sev = severityOf(t.severity);
      return buildSecretRow({
        key: t.name || '令牌', value: t.value,
        tags: [{ text: sev.label, cls: 'tag-sev' }],
        note: t.location ? ('位置：' + t.location) : ''
      });
    });

    const localHint = '仅列出疑似会话 / 令牌 / 密钥的项' +
      (counts.localTotal != null ? '（共 ' + counts.localTotal + ' 项）' : '');
    [
      buildSecretGroup('Cookie 值', 'document.cookie 与 Set-Cookie 响应头', cookieRows),
      buildSecretGroup('会话 sessionStorage', '当前标签页会话内有效', sessionRows),
      buildSecretGroup('本地存储 localStorage', localHint, localRows),
      buildSecretGroup('令牌 Token', '页面内容 / URL / 响应头中命中', tokenRows)
    ].forEach(function (g) { if (g) card.appendChild(g); });
    panel.appendChild(card);
  }

  /* 可能存在的漏洞：由敏感信息发现推断，按漏洞类型聚合并按严重级排序 */
  function vulnsOfFinding(f) {
    if (!f) return [];
    if (Array.isArray(f.vulns)) return f.vulns;
    if (SensitiveRules.vulnsFor) return SensitiveRules.vulnsFor(f.id) || [];
    return [];
  }

  function collectVulnSummary(findings) {
    const order = {};
    SensitiveRules.SEVERITIES.forEach(function (s) { order[s.id] = s.rank; });
    const map = {};
    (findings || []).forEach(function (f) {
      vulnsOfFinding(f).forEach(function (v) {
        let item = map[v.id];
        if (!item) {
          item = map[v.id] = {
            id: v.id, name: v.name, cwe: v.cwe || '', desc: v.desc || '',
            severity: f.severity || 'low', count: 0, hits: 0, related: []
          };
        }
        item.count++;
        item.hits += f.count || 1;
        const rk = order[f.severity] != null ? order[f.severity] : 9;
        const cur = order[item.severity] != null ? order[item.severity] : 9;
        if (rk < cur) item.severity = f.severity;
        if (item.related.length < 4 && item.related.indexOf(f.name) < 0) item.related.push(f.name);
      });
    });
    return Object.keys(map).map(function (k) { return map[k]; }).sort(function (a, b) {
      const ra = order[a.severity] != null ? order[a.severity] : 9;
      const rb = order[b.severity] != null ? order[b.severity] : 9;
      if (ra !== rb) return ra - rb;
      if (b.hits !== a.hits) return b.hits - a.hits;
      return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
    });
  }

  function buildVulnBlock(f) {
    const list = vulnsOfFinding(f);
    if (!list.length) return null;
    return h('div', { class: 'sens-vulns' }, [
      h('div', { class: 'sens-vulns-head', text: '可能存在的漏洞（推断）' })
    ].concat(list.map(function (v) {
      return h('div', { class: 'vuln-item' }, [
        h('div', { class: 'vuln-line' }, [
          h('span', { class: 'vuln-name', text: v.name }),
          v.cwe ? h('span', { class: 'vuln-cwe', text: v.cwe }) : null
        ]),
        v.desc ? h('div', { class: 'vuln-desc', text: v.desc }) : null
      ]);
    })));
  }

  function renderSensitive(r) {
    const panel = $('panel-sensitive');
    clear(panel);
    const findings = sensFindingsOf(r);
    if (!findings.length) {
      panel.appendChild(emptyState('✓', '未发现明显敏感信息', '基于当前页面已加载内容做本地规则匹配，结果仅供参考（Cookie / 令牌 / 会话值见「会话凭证」页签）'));
      return;
    }
    const stats = computeSensStats(findings);
    panel.appendChild(h('div', { class: 'sev-summary' }, [
      SensitiveRules.SEVERITIES.filter(function (s) { return stats[s.id] > 0; }).map(function (s) {
        return h('span', {
          class: 'sev-chip',
          style: 'background:' + s.bg + ';border-color:' + s.border + ';color:' + s.color
        }, [
          h('span', { class: 'sev-chip-num', text: stats[s.id] }),
          h('span', { text: s.label })
        ]);
      }),
      h('span', { class: 'mask-hint', text: '其余命中值已脱敏' })
    ]));

    // 可能存在的漏洞汇总（由敏感信息发现推断）
    const vulns = collectVulnSummary(findings);
    if (vulns.length) {
      const order = {};
      SensitiveRules.SEVERITIES.forEach(function (s) { order[s.id] = s.rank; });
      panel.appendChild(h('div', { class: 'vuln-summary' }, [
        h('div', { class: 'vuln-summary-head' }, [
          h('span', { class: 'vuln-summary-title', text: '可能存在的漏洞' }),
          h('span', { class: 'vuln-summary-count', text: vulns.length + ' 类' }),
          h('span', { class: 'vuln-summary-hint', text: '由敏感信息推断 · 仅供参考' })
        ])
      ].concat(vulns.map(function (v) {
        const sev = severityOf(v.severity);
        const rank = order[v.severity] == null ? 9 : order[v.severity];
        const nameCls = rank <= 1 ? ' vuln-name-high' : '';
        return h('div', { class: 'vuln-sum-item' }, [
          h('div', { class: 'vuln-line' }, [
            h('span', { class: 'vuln-name' + nameCls, text: v.name }),
            v.cwe ? h('span', { class: 'vuln-cwe', text: v.cwe }) : null,
            h('span', { class: 'vuln-sev', text: sev.label })
          ]),
          h('div', {
            class: 'vuln-rel',
            text: '关联发现：' + v.related.join('、') + (v.count > v.related.length ? ' 等 ' + v.count + ' 类' : '') +
              ' · ' + v.hits + ' 处'
          })
        ]);
      }))));
    }

    const filter = h('select', { 'aria-label': '按类别筛选敏感信息' });
    filter.appendChild(h('option', { value: 'all', text: '全部类别（' + findings.length + '）' }));
    SensitiveRules.CATEGORIES.forEach(function (c) {
      const n = findings.filter(function (f) { return f.category === c.id; }).length;
      if (n) filter.appendChild(h('option', { value: c.id, text: c.label + '（' + n + '）' }));
    });
    const listBox = h('div');
    filter.addEventListener('change', function () { drawSensitiveList(findings, filter.value, listBox); });
    panel.appendChild(h('div', { class: 'filter-bar' }, [
      filter,
      h('span', { class: 'filter-hint', text: '仅本地特征匹配' })
    ]));
    panel.appendChild(listBox);
    drawSensitiveList(findings, 'all', listBox);
  }

  function drawSensitiveList(findings, filter, box) {
    clear(box);
    const list = filter === 'all' ? findings : findings.filter(function (f) { return f.category === filter; });
    if (!list.length) {
      box.appendChild(emptyState('∅', '暂无匹配项'));
      return;
    }
    list.forEach(function (f) {
      const meta = SensitiveRules.meta(f.id) || {};
      const sev = severityOf(f.severity);
      const cat = sensCategoryOf(f.category);
      const card = h('div', { class: 'sens-card', style: 'border-left-color:' + sev.color });
      const total = f.count || (f.hits || []).length;
      card.appendChild(h('div', { class: 'sens-head' }, [
        h('span', {
          class: 'sev-pill',
          style: 'background:' + sev.bg + ';color:' + sev.color + ';border-color:' + sev.border,
          text: sev.label
        }),
        h('span', { class: 'sens-name', text: f.name }),
        h('span', { class: 'sens-count', text: total + ' 处' })
      ]));
      card.appendChild(h('div', { class: 'sens-cat' }, [
        h('span', { class: 'sens-cat-dot', style: 'background:' + cat.color }),
        cat.label
      ]));
      const desc = f.description || meta.description;
      if (desc) card.appendChild(h('div', { class: 'sens-desc', text: desc }));
      const hits = (f.hits || []).slice(0, 4);
      hits.forEach(function (hit) {
        card.appendChild(h('div', { class: 'sens-hit' }, [
          h('div', { class: 'sens-path' }, [
            h('span', { class: 'sens-path-tag', text: '路径' }),
            h('span', { class: 'sens-loc', text: hit.location })
          ]),
          h('code', { class: 'sens-val', text: hit.value })
        ]));
      });
      if (total > hits.length) {
        card.appendChild(h('div', { class: 'sens-more', text: '另有 ' + (total - hits.length) + ' 处未展开' }));
      }
      const vulnBlock = buildVulnBlock(f);
      if (vulnBlock) card.appendChild(vulnBlock);
      const sug = f.suggestion || meta.suggestion;
      if (sug) card.appendChild(h('div', { class: 'sens-sug', text: '建议：' + sug }));
      box.appendChild(card);
    });
  }

  function renderEvidence(r) {
    const panel = $('panel-evidence');
    clear(panel);
    const results = r.results || [];

    const listBox = h('div');
    const select = h('select', { 'aria-label': '按技术筛选证据' });
    select.appendChild(h('option', { value: 'all', text: '全部技术（' + results.length + '）' }));
    results.forEach(function (item) {
      select.appendChild(h('option', { value: item.id, text: item.name + ' (' + item.confidence + '%)' }));
    });
    select.addEventListener('change', function () { drawEvidenceList(results, select.value, listBox); });

    panel.appendChild(h('div', { class: 'filter-bar' }, [
      select,
      h('span', { class: 'filter-hint', text: '命中的指纹证据' })
    ]));
    panel.appendChild(listBox);
    drawEvidenceList(results, 'all', listBox);
  }

  function drawEvidenceList(results, filter, box) {
    clear(box);
    const list = filter === 'all' ? results : results.filter(function (x) { return x.id === filter; });
    if (!list.length) {
      box.appendChild(emptyState('∅', '暂无证据'));
      return;
    }
    list.forEach(function (item) {
      const cat = categoryOf(item.category);
      const lv = confLevel(item.confidence);
      const group = h('div', { class: 'ev-group' }, [
        h('div', { class: 'ev-title' }, [
          h('span', { style: 'color:' + cat.color, text: '●' }),
          ' ' + item.name,
          item.version ? h('span', { class: 'ver-pill ev-ver', text: 'v' + item.version }) : null,
          item.direct === false ? h('span', { class: 'implied-pill ev-ver', text: '推断' }) : null,
          h('span', { class: 'conf-chip ' + lv.key, title: '置信度 ' + lv.hint, text: item.confidence + '%' })
        ])
      ]);
      (item.evidence || []).forEach(function (ev) {
        group.appendChild(h('div', { class: 'ev-item' }, [
          h('div', { class: 'ev-source', text: ev.source }),
          h('div', { class: 'ev-match', text: ev.matched })
        ]));
      });
      box.appendChild(group);
    });
  }

  function renderHeaders(r) {
    const panel = $('panel-headers');
    clear(panel);
    const headers = r.headers || {};
    const keys = Object.keys(headers).sort();
    if (!keys.length) {
      panel.appendChild(emptyState('⌁',
        r.headersMissing ? '未捕获到主文档响应头' : '响应头为空',
        r.headersMissing ? '请点击右上角 ⟳ 重新加载并抓取响应头' : ''));
      return;
    }
    const list = h('div', { class: 'header-list' });
    keys.forEach(function (k) {
      list.appendChild(h('div', { class: 'header-row' }, [
        h('div', { class: 'header-key', text: k }),
        h('div', { class: 'header-val', text: headers[k] })
      ]));
    });
    panel.appendChild(list);
  }

  /* ==================== AI 分析面板 ==================== */

  function aiProviderLabel(id) {
    const p = PROVIDER_MAP[id];
    return p ? p.label : '自定义接口';
  }

  /* 仅提取已脱敏的扫描摘要字段，作为发送给 AI 的全部内容（不含响应头原文、Cookie 与完整密钥） */
  function aiReportPayload(r) {
    const sens = sensFindingsOf(r);
    const stats = (r && r.sensitive && r.sensitive.stats) || computeSensStats(sens);
    return {
      url: r.url || '',
      title: r.title || '',
      scannedAt: r.scannedAt || null,
      architectureTags: (r.architectureTags || []).slice(0, 12),
      results: (r.results || []).slice(0, 40).map(function (x) {
        return {
          name: x.name,
          category: x.category,
          categoryLabel: categoryOf(x.category).label,
          categories: (x.categories || [x.category]).slice(0, 4),
          version: String(x.version || '').slice(0, 24),
          direct: x.direct !== false,
          confidence: x.confidence,
          evidence: (x.evidence || []).slice(0, 4).map(function (ev) {
            return { source: String(ev.source || '').slice(0, 60), matched: String(ev.matched || '').slice(0, 160) };
          })
        };
      }),
      sensitive: {
        stats: {
          count: stats.count || 0, critical: stats.critical || 0, high: stats.high || 0,
          medium: stats.medium || 0, low: stats.low || 0, totalHits: stats.totalHits || 0
        },
        findings: sens.slice(0, 30).map(function (f) {
          return {
            name: f.name, severity: f.severity, category: f.category, count: f.count || 0,
            description: String(f.description || '').slice(0, 160),
            possibleVulns: vulnsOfFinding(f).slice(0, 4).map(function (v) {
              return String(v.name || '').slice(0, 40) + (v.cwe ? ' [' + v.cwe + ']' : '');
            }),
            hits: (f.hits || []).slice(0, 3).map(function (hit) {
              return { location: String(hit.location || '').slice(0, 240), value: String(hit.value || '').slice(0, 160) };
            })
          };
        }),
        possibleVulns: collectVulnSummary(sens).slice(0, 15).map(function (v) {
          return {
            name: String(v.name || '').slice(0, 50), cwe: v.cwe || '', severity: v.severity,
            findings: v.count, hits: v.hits,
            related: (v.related || []).slice(0, 4)
          };
        })
      }
    };
  }

  async function loadAiState() {
    const cfgResp = await send({ type: 'AI_GET_CONFIG' });
    aiConfig = (cfgResp && cfgResp.config) || Object.assign({}, EMPTY_AI_CONFIG);
    if (!aiDraft) aiEditing = !aiConfig.configured;
    const tab = await activeTab();
    let res = null;
    if (tab) {
      const r = await send({ type: 'AI_GET_RESULT', tabId: tab.id });
      res = (r && r.result) || null;
      // 结果与当前展示的报告不是同一地址（切换了页面或查看历史）时不展示旧结果
      if (res && currentReport && res.url && currentReport.url && res.url !== currentReport.url) res = null;
    }
    aiResult = res;
    renderAi();
  }

  function buildAiFormCard(cfg) {
    if (!aiDraft) {
      const preset = PROVIDER_MAP[cfg.provider] || AI_PROVIDERS[0];
      aiDraft = {
        provider: preset.id,
        baseUrl: cfg.baseUrl || preset.baseUrl,
        model: cfg.model || preset.model,
        remember: !!cfg.remember
      };
    }
    const draft = aiDraft;

    const providerSel = h('select', { id: 'aiProvider', 'aria-label': 'AI 服务商' });
    AI_PROVIDERS.forEach(function (p) {
      const opt = h('option', { value: p.id, text: p.label });
      if (p.id === draft.provider) opt.selected = true;
      providerSel.appendChild(opt);
    });
    const baseInput = h('input', { id: 'aiBase', type: 'url', value: draft.baseUrl, placeholder: 'https://api.deepseek.com/v1', spellcheck: 'false', autocomplete: 'off' });
    const modelInput = h('input', { id: 'aiModel', type: 'text', value: draft.model, placeholder: '例如 deepseek-chat / gpt-4o-mini', spellcheck: 'false', autocomplete: 'off' });
    providerSel.addEventListener('change', function () {
      const p = PROVIDER_MAP[providerSel.value] || AI_PROVIDERS[0];
      draft.provider = p.id;
      if (p.id !== 'custom') {
        draft.baseUrl = p.baseUrl;
        draft.model = p.model;
        baseInput.value = p.baseUrl;
        modelInput.value = p.model;
      }
    });
    baseInput.addEventListener('input', function () { draft.baseUrl = baseInput.value; });
    modelInput.addEventListener('input', function () { draft.model = modelInput.value; });

    const keyInput = h('input', {
      id: 'aiKey', type: 'password', value: '', spellcheck: 'false', autocomplete: 'off',
      placeholder: cfg.hasKey ? ('已保存密钥 ' + cfg.keyPreview + '，留空表示沿用') : '粘贴你的 API Key（仅保存在本机）'
    });
    const showBtn = h('button', { type: 'button', class: 'ai-mini-btn', text: '显示' });
    showBtn.addEventListener('click', function () {
      const visible = keyInput.type === 'text';
      keyInput.type = visible ? 'password' : 'text';
      showBtn.textContent = visible ? '显示' : '隐藏';
    });

    const rememberBox = h('input', { id: 'aiRemember', type: 'checkbox' });
    rememberBox.checked = !!draft.remember;
    rememberBox.addEventListener('change', function () { draft.remember = rememberBox.checked; });

    const saveAnalyzeBtn = h('button', { type: 'button', class: 'ai-primary-btn', text: '保存并开始分析' });
    saveAnalyzeBtn.addEventListener('click', async function () {
      if (aiLoading) return;
      const ok = await saveAiForm();
      if (ok) runAiAnalyze();
    });
    const saveOnlyBtn = h('button', { type: 'button', class: 'ai-ghost-btn', text: '仅保存' });
    saveOnlyBtn.addEventListener('click', function () { saveAiForm(); });
    const btns = [saveAnalyzeBtn, saveOnlyBtn];
    if (cfg.configured) {
      const cancelBtn = h('button', { type: 'button', class: 'ai-ghost-btn', text: '取消' });
      cancelBtn.addEventListener('click', function () { aiDraft = null; aiEditing = false; aiError = ''; renderAi(); });
      btns.push(cancelBtn);
    }

    return h('div', { class: 'ai-card' }, [
      h('div', { class: 'ai-card-head' }, [
        h('span', { class: 'ai-card-title', text: '配置 AI 模型' }),
        h('span', { class: 'ai-card-sub', text: 'OpenAI 兼容接口' })
      ]),
      h('div', { class: 'ai-field' }, [
        h('label', { for: 'aiProvider', text: '服务商' }),
        providerSel
      ]),
      h('div', { class: 'ai-field' }, [
        h('label', { for: 'aiBase', text: '接口地址（Base URL）' }),
        baseInput
      ]),
      h('div', { class: 'ai-field' }, [
        h('label', { for: 'aiModel', text: '模型名称' }),
        modelInput
      ]),
      h('div', { class: 'ai-field' }, [
        h('label', { for: 'aiKey', text: 'API Key' }),
        h('div', { class: 'ai-key-row' }, [keyInput, showBtn])
      ]),
      h('label', { class: 'ai-check', for: 'aiRemember' }, [
        rememberBox,
        h('span', { text: '在本机记住密钥（默认仅本次浏览器会话有效，关闭浏览器即清除）' })
      ]),
      h('div', { class: 'ai-btn-row' }, btns),
      h('div', { class: 'ai-hint', text: '接口地址需为 https://（本机 Ollama 等可使用 http://localhost）。密钥仅保存在本机浏览器且不会回显；点击「保存并开始分析」后，才会把已脱敏的扫描摘要发送到上述接口，不发送原始页面内容、Cookie 或完整密钥。' })
    ]);
  }

  function buildAiSummaryCard(cfg) {
    const keyText = cfg.hasKey
      ? (cfg.keyPreview + (cfg.remember ? '（已保存到本机）' : '（仅本次会话）'))
      : '未填写（本机接口）';
    const editBtn = h('button', { type: 'button', class: 'ai-mini-btn', style: 'padding:5px 9px', text: '修改配置' });
    editBtn.addEventListener('click', function () { aiDraft = null; aiEditing = true; aiError = ''; renderAi(); });
    const clearBtn = h('button', { type: 'button', class: 'ai-mini-btn', style: 'padding:5px 9px', text: '清除密钥' });
    clearBtn.addEventListener('click', async function () {
      const resp = await send({ type: 'AI_CLEAR_CONFIG' });
      aiConfig = (resp && resp.config) || Object.assign({}, EMPTY_AI_CONFIG);
      aiResult = null;
      aiDraft = null;
      aiEditing = true;
      aiError = '';
      renderAi();
    });
    return h('div', { class: 'ai-card' }, [
      h('div', { class: 'ai-card-head' }, [
        h('span', { class: 'ai-card-title', text: 'AI 模型配置' }),
        h('span', { class: 'ai-card-sub', text: '密钥仅保存在本机' })
      ]),
      h('div', { class: 'ai-summary' }, [
        h('div', { class: 'ai-summary-row' }, [
          h('span', { class: 'ai-summary-k', text: '服务商' }),
          h('span', { class: 'ai-summary-v', text: aiProviderLabel(cfg.provider) })
        ]),
        h('div', { class: 'ai-summary-row' }, [
          h('span', { class: 'ai-summary-k', text: '模型' }),
          h('span', { class: 'ai-summary-v', text: cfg.model })
        ]),
        h('div', { class: 'ai-summary-row' }, [
          h('span', { class: 'ai-summary-k', text: '接口' }),
          h('span', { class: 'ai-summary-v mono', text: cfg.baseUrl })
        ]),
        h('div', { class: 'ai-summary-row' }, [
          h('span', { class: 'ai-summary-k', text: '密钥' }),
          h('span', { class: 'ai-summary-v mono', text: keyText })
        ])
      ]),
      h('div', { class: 'ai-btn-row', style: 'margin:9px 0 0' }, [editBtn, clearBtn])
    ]);
  }

  function renderAi() {
    const panel = $('panel-ai');
    if (!panel) return;
    clear(panel);
    const cfg = aiConfig || EMPTY_AI_CONFIG;
    const showForm = aiEditing || !cfg.configured;

    if (showForm) {
      panel.appendChild(buildAiFormCard(cfg));
    } else {
      panel.appendChild(buildAiSummaryCard(cfg));
      const btn = h('button', {
        type: 'button', class: 'ai-primary-btn',
        text: aiLoading ? 'AI 正在分析…' : (aiResult ? '重新分析' : '开始 AI 分析')
      });
      btn.disabled = aiLoading || !currentReport;
      btn.addEventListener('click', function () { runAiAnalyze(); });
      panel.appendChild(h('div', { class: 'ai-btn-row' }, [btn]));
      if (!currentReport) {
        panel.appendChild(h('div', { class: 'ai-hint', text: '当前没有可用的扫描结果，请先打开一个 http/https 网页。' }));
      }
    }

    if (aiError) panel.appendChild(h('div', { class: 'ai-error', text: aiError }));

    if (aiLoading) {
      panel.appendChild(h('div', { class: 'ai-loading' }, [
        h('span', { class: 'ai-spinner' }),
        h('span', { text: 'AI 正在分析，请稍候（通常 5–30 秒，期间请保持弹窗打开）…' })
      ]));
    }

    if (aiResult) panel.appendChild(buildAiResultCard(aiResult));

    panel.appendChild(h('div', {
      class: 'ai-disclaimer',
      text: '说明：AI 分析由你配置的第三方模型生成，可能存在偏差，请结合人工复核；仅将已脱敏的扫描摘要发送到上述接口，点击「开始 AI 分析」前不会产生任何外部请求。'
    }));
  }

  async function saveAiForm() {
    const providerEl = $('aiProvider');
    const baseEl = $('aiBase');
    const modelEl = $('aiModel');
    const keyEl = $('aiKey');
    const rememberEl = $('aiRemember');
    if (!providerEl || !baseEl || !modelEl || !keyEl || !rememberEl) {
      aiError = '配置表单已失效，请重新打开 AI 分析页签';
      renderAi();
      return false;
    }
    const config = {
      provider: providerEl.value,
      baseUrl: baseEl.value.trim(),
      model: modelEl.value.trim(),
      apiKey: keyEl.value.trim(),
      remember: !!rememberEl.checked
    };
    aiDraft = { provider: config.provider, baseUrl: config.baseUrl, model: config.model, remember: config.remember };
    const resp = await send({ type: 'AI_SAVE_CONFIG', config: config });
    // 无论成功失败都清空输入框中的密钥，避免明文密钥停留在 DOM 中
    keyEl.value = '';
    if (!resp || resp.error) {
      aiError = (resp && resp.error) || '保存 AI 配置失败';
      renderAi();
      return false;
    }
    aiConfig = resp.config || Object.assign({}, EMPTY_AI_CONFIG);
    aiDraft = null;
    aiEditing = false;
    aiError = '';
    renderAi();
    return true;
  }

  async function runAiAnalyze() {
    if (aiLoading) return;
    if (!currentReport) {
      aiError = '请先打开一个可扫描的 http/https 网页并完成扫描';
      renderAi();
      return;
    }
    if (aiEditing || !aiConfig || !aiConfig.configured) {
      const ok = await saveAiForm();
      if (!ok) return;
    }
    const tab = await activeTab();
    if (!tab) { aiError = '未找到活动标签页'; renderAi(); return; }
    aiLoading = true;
    aiError = '';
    aiResult = null;
    renderAi();
    let resp = null;
    try {
      resp = await send({ type: 'AI_ANALYZE', tabId: tab.id, report: aiReportPayload(currentReport) });
    } catch (e) {
      resp = { error: 'AI 分析请求失败，请稍后重试' };
    }
    aiLoading = false;
    if (!resp || resp.error) aiError = (resp && resp.error) || 'AI 分析失败，请稍后重试';
    else aiResult = resp.result || null;
    renderAi();
  }

  /* 极简 Markdown 渲染：仅支持标题、列表、粗体、行内代码、代码块与分隔线；
   * 全部节点经 textContent 写入，不解析 HTML，天然防注入。 */
  function inlineMd(text) {
    const out = [];
    const s = String(text || '');
    const re = /(\*\*[^*]+\*\*|`[^`]+`)/g;
    let last = 0;
    let m;
    while ((m = re.exec(s)) !== null) {
      if (m.index > last) out.push(s.slice(last, m.index));
      const tok = m[0];
      if (tok.charAt(0) === '`') out.push(h('code', { class: 'md-code', text: tok.slice(1, -1) }));
      else out.push(h('strong', { text: tok.slice(2, -2) }));
      last = m.index + tok.length;
    }
    if (last < s.length) out.push(s.slice(last));
    return out;
  }

  function renderMarkdown(text) {
    const wrap = h('div', { class: 'ai-md' });
    const lines = String(text || '').replace(/\r\n?/g, '\n').split('\n');
    let list = null;
    let listType = '';
    let inCode = false;
    let codeLines = [];
    function closeList() { list = null; listType = ''; }
    function flushCode() {
      if (!codeLines.length) return;
      wrap.appendChild(h('pre', { class: 'ai-pre' }, [h('code', { text: codeLines.join('\n') })]));
      codeLines = [];
    }
    lines.forEach(function (raw) {
      const line = raw.replace(/\s+$/, '');
      if (/^\s*```/.test(line)) {
        if (inCode) { inCode = false; flushCode(); } else { inCode = true; codeLines = []; }
        return;
      }
      if (inCode) { codeLines.push(raw); return; }
      if (!line.trim()) { closeList(); return; }
      const hm = /^(#{1,6})\s+(.*)$/.exec(line.trim());
      if (hm) {
        closeList();
        wrap.appendChild(h('div', { class: 'ai-h' }, inlineMd(hm[2])));
        return;
      }
      if (/^\s*(?:-{3,}|\*{3,})\s*$/.test(line)) {
        closeList();
        wrap.appendChild(h('hr', { class: 'ai-hr' }));
        return;
      }
      const ul = /^\s*[-*•]\s+(.*)$/.exec(line);
      const ol = /^\s*(\d+)[.、)]\s+(.*)$/.exec(line);
      if (ul || ol) {
        const type = ul ? 'ul' : 'ol';
        if (!list || listType !== type) {
          list = h(type, { class: 'ai-list' });
          listType = type;
          wrap.appendChild(list);
        }
        list.appendChild(h('li', null, inlineMd(ul ? ul[1] : ol[2])));
        return;
      }
      closeList();
      wrap.appendChild(h('p', { class: 'ai-p' }, inlineMd(line)));
    });
    if (inCode) flushCode();
    return wrap;
  }

  function buildAiResultCard(r) {
    const meta = [];
    if (r.model) meta.push('模型 ' + r.model);
    if (r.at) meta.push(fmtTime(r.at));
    if (r.usage && (r.usage.prompt || r.usage.completion)) meta.push('tokens ' + (r.usage.prompt + r.usage.completion));
    const copyBtn = h('button', { type: 'button', class: 'text-btn', text: '复制分析结果' });
    copyBtn.addEventListener('click', function () {
      copyText(r.content || '').then(function (ok) {
        copyBtn.textContent = ok ? '已复制 ✓' : '复制失败';
        setTimeout(function () { copyBtn.textContent = '复制分析结果'; }, 1400);
      });
    });
    const clearBtn = h('button', { type: 'button', class: 'text-btn', text: '清空结果' });
    clearBtn.addEventListener('click', async function () {
      const tab = await activeTab();
      if (tab) await send({ type: 'AI_CLEAR_RESULT', tabId: tab.id });
      aiResult = null;
      renderAi();
    });
    return h('div', { class: 'ai-card' }, [
      h('div', { class: 'ai-result-head' }, [
        h('span', { class: 'ai-result-title', text: 'AI 分析结果' }),
        h('span', { class: 'ai-result-meta', text: meta.join(' · ') })
      ]),
      renderMarkdown(r.content || ''),
      h('div', { class: 'ai-result-actions' }, [copyBtn, clearBtn])
    ]);
  }

  function renderHistory(history) {
    const panel = $('panel-history');
    clear(panel);
    if (!history || !history.length) {
      panel.appendChild(emptyState('◷', '暂无扫描历史'));
      return;
    }
    const clearBtn = h('button', { class: 'text-btn', text: '清空' });
    clearBtn.addEventListener('click', async function () {
      await send({ type: 'CLEAR_HISTORY' });
      renderHistory([]);
    });
    panel.appendChild(h('div', { class: 'hist-head' }, [
      h('span', { text: '最近 ' + history.length + ' 条扫描记录（仅本机保存）' }),
      clearBtn
    ]));

    history.forEach(function (entry) {
      let host = entry.url;
      try { host = new URL(entry.url).host; } catch (e) { /* ignore */ }
      const subParts = [];
      if ((entry.tags || []).length) subParts.push(entry.tags.join(' · '));
      else if (entry.title) subParts.push(entry.title);
      if (entry.sensitiveCount) subParts.push('敏感 ' + entry.sensitiveCount);
      subParts.push(fmtTime(entry.scannedAt));
      const item = h('div', { class: 'hist-item', role: 'button', tabindex: '0' }, [
        h('div', { class: 'hist-main' }, [
          h('div', { class: 'hist-url', text: host }),
          h('div', { class: 'hist-sub', text: subParts.join(' · ') })
        ]),
        h('span', { class: 'hist-count', text: entry.count + ' 项' })
      ]);
      const open = function () {
        viewingHistory = true;
        activeTabName = 'overview';
        const sens = Array.isArray(entry.sensitive) ? entry.sensitive : [];
        render({
          url: entry.url,
          title: entry.title,
          scannedAt: entry.scannedAt,
          architectureTags: entry.tags || [],
          results: entry.results || [],
          headers: {},
          headersMissing: true,
          sensitive: { findings: sens, stats: computeSensStats(sens) }
        });
        switchTab('overview');
      };
      item.addEventListener('click', open);
      item.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(); }
      });
      panel.appendChild(item);
    });
  }

  function setNotice(text) {
    const notice = $('notice');
    if (text) {
      notice.textContent = text;
      notice.classList.remove('hidden');
    } else {
      notice.textContent = '';
      notice.classList.add('hidden');
    }
  }

  function setSensitiveTabCount(n) {
    const badge = $('sensitiveTabCount');
    if (!badge) return;
    if (n > 0) {
      badge.textContent = n > 99 ? '99+' : String(n);
      badge.classList.remove('hidden');
    } else {
      badge.textContent = '';
      badge.classList.add('hidden');
    }
  }

  function setSecretsTabCount(n) {
    const badge = $('secretsTabCount');
    if (!badge) return;
    if (n > 0) {
      badge.textContent = n > 99 ? '99+' : String(n);
      badge.classList.remove('hidden');
    } else {
      badge.textContent = '';
      badge.classList.add('hidden');
    }
  }

  function secretsTotalOf(r) {
    const sec = r && r.sensitive && r.sensitive.secrets;
    if (!sec || typeof sec !== 'object') return 0;
    const len = function (a) { return Array.isArray(a) ? a.length : 0; };
    return len(sec.cookies) + len(sec.session) + len(sec.local) + len(sec.tokens);
  }

  function markAllDirty() {
    Object.keys(dirtyTabs).forEach(function (k) { dirtyTabs[k] = true; });
  }

  function emptyReport() {
    return {
      results: [], headers: {}, headersMissing: false, architectureTags: [],
      sensitive: { findings: [], stats: computeSensStats([]) }
    };
  }

  /* 仅渲染当前激活的页签；其余页签在首次切换时才构建 DOM（懒渲染，显著缩短弹窗打开耗时） */
  function renderActiveTab(force) {
    const name = activeTabName;
    if (name === 'history') {
      dirtyTabs.history = false;
      send({ type: 'GET_HISTORY' }).then(function (resp) {
        renderHistory(resp && resp.history ? resp.history : []);
      });
      return;
    }
    if (name === 'ai') {
      dirtyTabs.ai = false;
      loadAiState();
      return;
    }
    if (!force && !dirtyTabs[name]) return;
    const r = currentReport || emptyReport();
    if (name === 'overview') {
      if (currentReport) renderOverview(r);
      else {
        clear($('panel-overview'));
        $('panel-overview').appendChild(emptyState('!', '无法获取扫描结果', currentError || ''));
      }
    } else if (name === 'evidence') renderEvidence(r);
    else if (name === 'headers') renderHeaders(r);
    else if (name === 'secrets') renderSecrets(r);
    else if (name === 'sensitive') renderSensitive(r);
    dirtyTabs[name] = false;
  }

  function render(r) {
    if (!r || r.error) {
      currentReport = null;
      currentError = (r && r.error) || '无法获取扫描结果';
      viewingHistory = false;
      $('domain').textContent = '无法扫描当前页面';
      $('pageTitle').textContent = '';
      $('urlLine').textContent = '';
      $('hitBadge').textContent = '--';
      clear($('archTags'));
      $('metaLine').textContent = '';
      setSensitiveTabCount(0);
      setSecretsTabCount(0);
      setNotice(currentError);
      markAllDirty();
      dirtyTabs.overview = false;
      clear($('panel-overview'));
      $('panel-overview').appendChild(emptyState('!', '无法获取扫描结果', currentError));
      if (activeTabName !== 'overview') renderActiveTab(true);
      return;
    }

    currentReport = r;
    currentError = '';
    if (r.url !== lastRenderedUrl) {
      lastRenderedUrl = r.url;
      techFilter = '';
      expandedTech = '';
    }
    let host = r.url;
    try { host = new URL(r.url).host; } catch (e) { /* ignore */ }
    $('domain').textContent = host;
    $('pageTitle').textContent = r.title || '';
    $('urlLine').textContent = r.url;
    $('hitBadge').textContent = (r.results || []).length + ' 项技术';

    const tagsBox = $('archTags');
    clear(tagsBox);
    const tags = r.architectureTags || [];
    if (tags.length) {
      tags.forEach(function (t) { tagsBox.appendChild(h('span', { class: 'arch-tag', text: t })); });
    } else {
      tagsBox.appendChild(h('span', {
        class: 'arch-tag',
        style: 'background:#f1f5f9;color:#475569;border-color:#e2e8f0',
        text: '未识别明显架构特征'
      }));
    }

    const stats = r.stats || {};
    const sens = sensFindingsOf(r);
    const sensStats = r.sensitive && r.sensitive.stats ? r.sensitive.stats : computeSensStats(sens);
    setSensitiveTabCount(sens.length);
    setSecretsTabCount(secretsTotalOf(r));
    const timings = r.timings && typeof r.timings.total === 'number' ? r.timings : null;
    const metaLine = $('metaLine');
    metaLine.textContent = fmtTime(r.scannedAt) + ' · 只读模式' +
      (stats.techCount || stats.ruleCount ? ' · 技术库 ' + (stats.techCount || stats.ruleCount) + ' 项' : '') +
      (stats.impliedCount ? ' · 推断 ' + stats.impliedCount + ' 项' : '') +
      (stats.headerCount ? ' · 响应头 ' + stats.headerCount + ' 个' : '') +
      (stats.cookieCount ? ' · Cookie ' + stats.cookieCount + ' 个' : '') +
      (sens.length ? ' · 敏感信息 ' + sens.length + ' 类/' + (sensStats.totalHits || 0) + ' 处' : '') +
      (timings && !viewingHistory ? ' · 耗时 ' + timings.total + ' ms' : '') +
      (viewingHistory ? ' · 历史记录' : '');
    metaLine.title = timings
      ? ('扫描耗时 ' + timings.total + ' ms（采集与探测 ' + timings.collect + ' ms · 技术识别 ' + timings.tech + ' ms · 敏感信息 ' + timings.sensitive + ' ms）')
      : '';

    if (viewingHistory) {
      setNotice('当前为历史记录（不含完整响应头与完整命中明细），点击右上角 ⟳ 可扫描当前标签页。');
    } else if (r.headersMissing) {
      setNotice('未捕获主文档响应头（扩展安装前已打开的页面可能如此），点击右上角 ⟳ 重载并抓取完整响应头。');
    } else {
      setNotice('');
    }

    markAllDirty();
    renderActiveTab(true);
    $('footerInfo').textContent = '风格指纹 · 被动只读 · 会话/令牌/Cookie 值本地展示' +
      (stats.techCount || stats.ruleCount ? ' · 技术库 ' + (stats.techCount || stats.ruleCount) + ' 项 / ' + (stats.categoryCount || TechRules.CATEGORIES.length) + ' 类' : '');
  }

  function switchTab(name) {
    activeTabName = name;
    document.querySelectorAll('.tab').forEach(function (b) {
      b.classList.toggle('active', b.getAttribute('data-tab') === name);
    });
    document.querySelectorAll('.panel').forEach(function (p) {
      p.classList.toggle('active', p.id === 'panel-' + name);
    });
    renderActiveTab(false);
  }

  function reportText(r) {
    if (!r) return '';
    const lines = [
      '站点技术栈与敏感信息扫描报告（风格指纹 · 被动只读）',
      'URL: ' + r.url,
      '时间: ' + fmtTime(r.scannedAt),
      '架构标签: ' + (r.architectureTags || []).join(' / '),
      ''
    ];
    (r.results || []).forEach(function (item) {
      lines.push('[' + categoryOf(item.category).label + '] ' + item.name +
        (item.version ? ' v' + item.version : '') +
        ' (' + item.confidence + '%)' + (item.direct === false ? ' [推断]' : ''));
      (item.evidence || []).forEach(function (ev) {
        lines.push('  - ' + ev.source + ' => ' + ev.matched);
      });
    });

    const finds = sensFindingsOf(r);
    if (finds.length) {
      lines.push('');
      lines.push('【敏感信息发现】（命中值已脱敏，仅作安全排查线索；会话 / 令牌 / Cookie 明文值仅在扩展弹窗展示，不写入本报告）');
      finds.forEach(function (f) {
        const meta = SensitiveRules.meta(f.id) || {};
        const sev = severityOf(f.severity);
        const cat = sensCategoryOf(f.category);
        lines.push('[' + sev.label + '][' + cat.label + '] ' + f.name + '（' + (f.count || 1) + ' 处）');
        (f.hits || []).slice(0, 4).forEach(function (hit) {
          lines.push('  - 路径: ' + hit.location);
          lines.push('    命中值(脱敏): ' + hit.value);
        });
        const fv = vulnsOfFinding(f);
        if (fv.length) {
          lines.push('  可能存在的漏洞: ' + fv.map(function (v) {
            return v.name + (v.cwe ? ' [' + v.cwe + ']' : '');
          }).join('；'));
        }
        const sug = f.suggestion || meta.suggestion;
        if (sug) lines.push('  建议: ' + sug);
      });
      const vulns = collectVulnSummary(finds);
      if (vulns.length) {
        lines.push('');
        lines.push('【可能存在的漏洞】（由敏感信息发现推断，仅供排查参考，不代表漏洞已被证实）');
        vulns.forEach(function (v) {
          lines.push('- ' + v.name + (v.cwe ? ' [' + v.cwe + ']' : '') +
            '：关联发现 ' + v.count + ' 类 / ' + v.hits + ' 处（' + v.related.join('、') + '）');
        });
      }
    }
    return lines.join('\n');
  }

  async function doScan() {
    const tab = await activeTab();
    if (!tab) return;
    $('btnRescan').disabled = true;
    $('hitBadge').textContent = '扫描中…';
    const resp = await send({ type: 'RESCAN', tabId: tab.id });
    $('btnRescan').disabled = false;
    viewingHistory = false;
    render(resp);
  }

  async function doReloadScan() {
    const tab = await activeTab();
    if (!tab) return;
    const start = Date.now();
    const resp = await send({ type: 'RELOAD_SCAN', tabId: tab.id });
    if (!resp || resp.error || !resp.ok) {
      setNotice((resp && resp.error) || '无法重新加载页面');
      return;
    }
    $('btnReload').disabled = true;
    $('hitBadge').textContent = '重载中…';
    let tries = 0;
    const timer = setInterval(async function () {
      tries++;
      const r = await send({ type: 'GET_REPORT', tabId: tab.id });
      const ready = r && !r.error && r.scannedAt > start && !r.headersMissing;
      if (ready || tries >= 20) {
        clearInterval(timer);
        $('btnReload').disabled = false;
        if (ready) {
          viewingHistory = false;
          render(r);
        } else {
          if (r && !r.error) { viewingHistory = false; render(r); }
          setNotice('等待响应头超时，已显示当前可用结果。');
        }
      }
    }, 300);
  }

  document.querySelectorAll('.tab').forEach(function (b) {
    b.addEventListener('click', function () { switchTab(b.getAttribute('data-tab')); });
  });
  $('btnRescan').addEventListener('click', doScan);
  $('btnReload').addEventListener('click', doReloadScan);

  function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      return navigator.clipboard.writeText(text).then(function () { return true; }).catch(function () { return legacyCopy(text); });
    }
    return Promise.resolve(legacyCopy(text));
  }

  function legacyCopy(text) {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return !!ok;
    } catch (e) {
      return false;
    }
  }

  $('btnCopy').addEventListener('click', function () {
    const text = reportText(currentReport);
    if (!text) return;
    copyText(text).then(function (ok) {
      $('btnCopy').textContent = ok ? '已复制 ✓' : '复制失败';
      setTimeout(function () { $('btnCopy').textContent = '复制报告'; }, 1400);
    });
  });

  $('btnDownload').addEventListener('click', function () {
    if (!currentReport) return;
    const blob = new Blob([JSON.stringify(currentReport, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    let host = 'site';
    try { host = new URL(currentReport.url).hostname.replace(/[^a-z0-9.-]/gi, '_'); } catch (e) { /* ignore */ }
    a.href = url;
    a.download = 'tech-scan-' + host + '.json';
    a.click();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  });

  // 初始化：读取当前标签页的扫描报告（只读取，不访问目标站点）
  activeTab().then(async function (tab) {
    if (!tab) {
      render({ error: '未找到活动标签页' });
      return;
    }
    const resp = await send({ type: 'GET_REPORT', tabId: tab.id });
    if (resp && resp.error && resp.unsupported) {
      currentReport = null;
      currentError = resp.error;
      $('domain').textContent = '此页面不支持扫描';
      $('pageTitle').textContent = '';
      $('urlLine').textContent = '';
      $('hitBadge').textContent = '--';
      clear($('archTags'));
      $('metaLine').textContent = '';
      setSensitiveTabCount(0);
      setSecretsTabCount(0);
      setNotice(resp.error);
      clear($('panel-overview'));
      $('panel-overview').appendChild(emptyState('◎', '请打开一个 http:// 或 https:// 网站后重试'));
      markAllDirty();
      dirtyTabs.overview = false;
      if (activeTabName !== 'overview') renderActiveTab(true);
      return;
    }
    render(resp);
  });
})();
