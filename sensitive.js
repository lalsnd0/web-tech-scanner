/* 敏感信息发现规则库 — 纯本地匹配
 *
 * 安全与隐私边界：
 * 1. 只分析当前页面已经加载到浏览器中的内容（HTML、脚本/链接地址、页面 URL、响应头、Cookie、本地存储键值），
 *    不发起任何网络请求，不访问目标站点；
 * 2. 按用户要求，Cookie、sessionStorage、localStorage 与令牌（Token）的明文值会在扩展弹窗中本地展示；
 *    这些明文仅保存在浏览器会话内存（chrome.storage.session）中，不写入历史记录（chrome.storage.local）、
 *    不发送给 AI、不进入“复制报告”文本；
 * 3. 其它命中值（证件号、银行卡号、手机号、邮箱、内网地址等）在展示与报告中一律脱敏，不保存完整证件号、手机号、邮箱；
 * 4. 规则基于特征推断，结果仅作为安全排查线索，需人工复核；
 *    每条发现附带「可能存在的漏洞」推断（漏洞类型、CWE 编号、说明与严重级），同样仅为排查方向，不代表漏洞已被证实。
 *
 * 定位路径：每条命中均给出可复核的路径
 * - HTML 内容：元素路径（如 html > body > div#app > script:nth-of-type(2)）+ 所在上下文（内联脚本/元素属性等）+ 行列号；
 * - 资源地址：脚本/链接的序号与实际 URL 路径（URL 中敏感参数值已脱敏）；
 * - 页面地址：完整页面 URL（敏感参数值已脱敏）；
 * - 响应头：头名称（如 响应头 x-debug-token）；
 * - 本地存储：localStorage["键名"] / sessionStorage["键名"]。
 */
(function (root) {
  'use strict';

  const SEVERITIES = [
    { id: 'critical', label: '严重', color: '#dc2626', bg: '#fef2f2', border: '#fecaca', rank: 0 },
    { id: 'high', label: '高危', color: '#ea580c', bg: '#fff7ed', border: '#fed7aa', rank: 1 },
    { id: 'medium', label: '中危', color: '#b45309', bg: '#fffbeb', border: '#fde68a', rank: 2 },
    { id: 'low', label: '低危', color: '#475569', bg: '#f1f5f9', border: '#e2e8f0', rank: 3 }
  ];

  const CATEGORIES = [
    { id: 'credential', label: '密钥与凭据', color: '#dc2626', bg: '#fef2f2' },
    { id: 'personal', label: '个人信息', color: '#d97706', bg: '#fffbeb' },
    { id: 'exposure', label: '暴露面与配置', color: '#7c3aed', bg: '#f5f3ff' },
    { id: 'internal', label: '内部信息', color: '#0891b2', bg: '#ecfeff' }
  ];

  const MAX_HITS_PER_RULE = 6;
  const MAX_VALUE_LEN = 160;
  const MAX_LOCATION_LEN = 240;

  /* ==================== 脱敏工具 ==================== */

  function maskKeep(raw, head, tail) {
    const s = String(raw == null ? '' : raw);
    const h = head == null ? 4 : head;
    const t = tail == null ? 4 : tail;
    if (s.length <= h + t + 2) return s.charAt(0) + '••••';
    return s.slice(0, h) + '••••' + s.slice(-t);
  }

  function maskEmail(raw) {
    const at = String(raw).indexOf('@');
    if (at <= 1) return maskKeep(raw, 2, 2);
    const local = String(raw).slice(0, at);
    return (local.length <= 2 ? local.charAt(0) + '***' : local.slice(0, 2) + '***') + String(raw).slice(at);
  }

  function maskPhone(raw) { return raw.slice(0, 3) + '****' + raw.slice(-4); }
  function maskId(raw) { return raw.slice(0, 4) + '**********' + raw.slice(-4); }
  function maskCard(raw) { return raw.slice(0, 4) + ' **** **** ' + raw.slice(-4); }

  function maskUrlParam(raw) {
    return String(raw).replace(/=([^&#\s]{6,})/, function (m, v) { return '=' + maskKeep(v, 3, 3); });
  }

  function maskConn(raw) {
    const s = String(raw);
    if (/\/\/[^/@\s]+@/.test(s)) return s.replace(/\/\/[^/@\s]+@/, '//••••:••••@');
    return s.replace(/((?:password|passwd|pwd)=)([^&;\s]+)/i, function (m, k, v) { return k + maskKeep(v, 2, 2); });
  }

  function maskAssignment(raw) {
    const m = /^([A-Za-z0-9_-]+)\s*["']?\s*[:=]\s*["']?([^"'\s<>]+)/.exec(String(raw));
    if (!m) return maskKeep(raw, 4, 4);
    return m[1] + ' = ' + maskKeep(m[2], 3, 3);
  }

  function maskBearer(raw) {
    return String(raw).replace(/^(Bearer\s+)(\S+)$/i, function (m, p, t) { return p + maskKeep(t, 4, 4); });
  }

  function maskDiscord(raw) {
    return String(raw).replace(/(\/webhooks\/\d+\/)[A-Za-z0-9_-]+/, '$1••••');
  }

  function maskTelegram(raw) {
    const s = String(raw);
    const i = s.indexOf(':');
    if (i < 0) return maskKeep(s, 4, 4);
    return s.slice(0, i + 1) + maskKeep(s.slice(i + 1), 3, 3);
  }

  function maskField(raw, max) {
    const s = String(raw == null ? '' : raw).replace(/\s+/g, ' ').trim();
    const m = max || MAX_VALUE_LEN;
    return s.length > m ? s.slice(0, m - 1) + '…' : s;
  }

  /* ==================== 校验工具 ==================== */

  function clip(s, max) {
    s = String(s == null ? '' : s);
    return s.length > max ? s.slice(0, max - 1) + '…' : s;
  }

  function isPlaceholder(v) {
    const s = String(v).trim();
    if (s.length < 6) return true;
    if (/^(?:x+|\*+|\.+|_+|-+|\?+|#+)$/i.test(s)) return true;
    if (/^(?:null|undefined|none|nil|true|false|empty|test|demo|example|changeme|change_me|password|passwd|secret|token|string|number|required|optional|default|inherit|initial|unset|auto|hidden|visible|block|inline|flex|grid|pointer|relative|absolute|fixed|static|solid|dashed|transparent|currentcolor|nowrap|wrap|center|left|right|top|bottom|bold|normal|unknown|localhost)$/i.test(s)) return true;
    if (/^(\$|\{\{|<%|#\{|%\(|process\.env|import\.meta|os\.environ|getenv|env\.)/i.test(s)) return true;
    if (/(?:your[-_]?(?:api|key|secret|token|password|app)|example|placeholder|changeme|change[-_]?me|sample|dummy|fake|insert[-_]?here|replace[-_]?me|^x{3,}|xxx)/i.test(s)) return true;
    if (/[{}<>]|&[a-z]+;|\$\{/.test(s)) return true;
    if (!/\d/.test(s) && !/[A-Z]/.test(s) && !/[^A-Za-z0-9]/.test(s) && s.length < 16) return true;
    return false;
  }

  function validCnId(s) {
    if (!/^[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]$/.test(s)) return false;
    const w = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const c = '10X98765432';
    let sum = 0;
    for (let i = 0; i < 17; i++) sum += (s.charCodeAt(i) - 48) * w[i];
    return c.charAt(sum % 11) === s.charAt(17).toUpperCase();
  }

  function luhn(s) {
    let sum = 0;
    let alt = false;
    for (let i = s.length - 1; i >= 0; i--) {
      let n = s.charCodeAt(i) - 48;
      if (alt) { n *= 2; if (n > 9) n -= 9; }
      sum += n;
      alt = !alt;
    }
    return sum % 10 === 0;
  }

  function validBankCard(s) {
    if (!/^\d{16,19}$/.test(s)) return false;
    if (!/^(?:4|5[1-5]|62|3[47])/.test(s)) return false;
    return luhn(s);
  }

  function validJwt(s) {
    const parts = String(s).split('.');
    if (parts.length !== 3) return false;
    try {
      let p = parts[1].replace(/-/g, '+').replace(/_/g, '/');
      while (p.length % 4) p += '=';
      return /^\s*\{/.test(atob(p));
    } catch (e) {
      return false;
    }
  }

  const ASSET_TLDS = /^(?:png|jpe?g|gif|svg|webp|ico|bmp|avif|css|js|mjs|map|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|json|xml|html?)$/i;
  function validEmail(s) {
    const m = /^([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)$/.exec(String(s));
    if (!m) return false;
    const domain = m[2].toLowerCase();
    const tld = domain.split('.').pop();
    if (!/^[a-z]{2,24}$/.test(tld) || ASSET_TLDS.test(tld)) return false;
    if (/(?:^|\.)(?:example\.(?:com|org|net)|domain\.com|yourdomain\.com|email\.com|test\.com|sentry\.io|ingest\.[a-z0-9.-]*sentry\.io)$/.test(domain)) return false;
    return true;
  }

  /* ==================== 规则定义 ==================== */

  const COMMENT_KEYWORDS = /(?:密码|口令|账号|账户|后台|内网|测试|临时|password|passwd|pwd|secret|token|api[_-]?key|apikey|private|internal|todo|fixme|hack|debug|admin|credential|username)/i;
  const SESSION_COOKIE_RE = /(?:sess|session|sid|token|auth|jwt|login|remember|csrf|xsrf|credential)/i;
  const URL_SECRET_PARAM_RE = /([?&#](?:token|access_token|refresh_token|id_token|api_key|apikey|api-key|secret|password|passwd|pwd|auth|authorization|jwt|key|sign|signature|sig|session|sid|code)=)([^&#\s]{8,})/gi;

  /* 将 URL 中的账号密码与敏感参数值脱敏，供报告与历史记录持久化使用 */
  function maskUrl(url) {
    const s = String(url == null ? '' : url).replace(/^(https?:\/\/)[^/@\s]+@/i, '$1');
    return s.replace(URL_SECRET_PARAM_RE, function (m, prefix, value) {
      return prefix + (value.length > 6 ? value.slice(0, 3) + '••••' + value.slice(-3) : '••••');
    });
  }

  const RULES = [
    /* ==================== 密钥与凭据 ==================== */
    {
      id: 'private-key', name: '私钥文件内容', category: 'credential', severity: 'critical',
      description: '页面内容中出现 PEM 私钥标识，可能泄露服务器、代码签名或 SSH 私钥。',
      suggestion: '立即确认页面是否暴露私钥，吊销并轮换对应密钥，清除前端与代码仓库中的密钥材料。',
      scopes: ['html', 'headers'], remember: true,
      patterns: [/-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g],
      mask: function (raw) { return raw; }, maxHits: 3
    },
    {
      id: 'aws-access-key', name: 'AWS Access Key ID', category: 'credential', severity: 'critical',
      description: '疑似 AWS Access Key ID，泄露后可能被用于访问云上资源。',
      suggestion: '立即在 AWS IAM 中禁用并轮换该密钥，检查 CloudTrail 是否存在异常调用，改用后端临时凭证。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [/\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b/g]
    },
    {
      id: 'aliyun-access-key', name: '阿里云 AccessKey ID', category: 'credential', severity: 'critical',
      description: '疑似阿里云 AccessKey ID，泄露后可能被用于访问云上资源。',
      suggestion: '立即在 RAM 控制台禁用并轮换该 AccessKey，排查操作审计日志，避免在前端写入长期密钥。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [/\bLTAI[A-Za-z0-9]{12,20}\b/g]
    },
    {
      id: 'tencent-secret-id', name: '腾讯云 SecretId', category: 'credential', severity: 'critical',
      description: '疑似腾讯云 SecretId，泄露后可能被用于访问云上资源。',
      suggestion: '立即在访问管理中禁用并轮换该密钥，检查云审计日志，前端改用临时凭证。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [/\bAKID[A-Za-z0-9]{13,40}\b/g]
    },
    {
      id: 'github-token', name: 'GitHub 访问令牌', category: 'credential', severity: 'critical',
      description: '疑似 GitHub Personal Access Token / OAuth Token，可用于访问或修改代码仓库。',
      suggestion: '立即在 GitHub 设置中吊销该令牌，检查仓库安全日志与异常提交，改用最小权限的短期令牌。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [/(?:\bgh[pousr]_[A-Za-z0-9]{36,255}\b|\bgithub_pat_[A-Za-z0-9_]{60,255}\b)/g]
    },
    {
      id: 'gitlab-token', name: 'GitLab 访问令牌', category: 'credential', severity: 'critical',
      description: '疑似 GitLab Personal Access Token，可用于读取或修改代码仓库。',
      suggestion: '立即在 GitLab 中吊销该令牌，审查审计事件并轮换相关凭据。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [/\bglpat-[A-Za-z0-9_-]{20,}\b/g]
    },
    {
      id: 'slack-token', name: 'Slack 令牌', category: 'credential', severity: 'critical',
      description: '疑似 Slack Bot / User Token，泄露后可读取或向工作区发送消息。',
      suggestion: '立即在 Slack API 页面吊销该令牌并重新生成，检查应用安装范围与调用记录。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [/\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g]
    },
    {
      id: 'stripe-secret-key', name: 'Stripe 密钥', category: 'credential', severity: 'critical',
      description: '疑似 Stripe 私钥（sk_live_ / rk_live_），可用于发起扣款、退款或读取交易数据。',
      suggestion: '立即在 Stripe Dashboard 滚动（roll）该密钥，排查异常支付与 API 调用记录，前端只保留可公开的 publishable key。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [/\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b/g]
    },
    {
      id: 'openai-key', name: 'OpenAI API Key', category: 'credential', severity: 'critical',
      description: '疑似 OpenAI API Key，泄露后可能被盗用产生费用。',
      suggestion: '立即在 OpenAI 平台吊销该密钥并生成新密钥，检查用量与账单异常，将调用迁移到后端。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [/\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/g]
    },
    {
      id: 'anthropic-key', name: 'Anthropic API Key', category: 'credential', severity: 'critical',
      description: '疑似 Anthropic API Key，泄露后可能被盗用产生费用。',
      suggestion: '立即在 Anthropic Console 吊销该密钥并生成新密钥，检查用量异常，将调用迁移到后端。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [/\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g]
    },
    {
      id: 'google-api-key', name: 'Google API Key', category: 'credential', severity: 'high',
      description: '疑似 Google API Key（AIza 开头）。部分前端 Key 本身可公开，但未限制来源时可能被滥用。',
      suggestion: '在 Google Cloud Console 中为该 Key 设置 HTTP 来源/API 限制，确认配额与账单告警；如为服务端 Key 请立即轮换。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [/\bAIza[0-9A-Za-z_-]{35}\b/g]
    },
    {
      id: 'google-oauth-secret', name: 'Google OAuth Client Secret', category: 'credential', severity: 'high',
      description: '疑似 Google OAuth Client Secret，泄露后可能被用于仿冒 OAuth 流程。',
      suggestion: '立即在 Google Cloud Console 重置该 OAuth 客户端密钥，并检查已授权的重定向 URI。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [/\bGOCSPX-[A-Za-z0-9_-]{20,}\b/g]
    },
    {
      id: 'sendgrid-key', name: 'SendGrid API Key', category: 'credential', severity: 'critical',
      description: '疑似 SendGrid API Key，泄露后可被用于发送钓鱼邮件或读取邮件统计。',
      suggestion: '立即在 SendGrid 吊销该 Key 并重新生成，限制权限范围，将发送逻辑放在后端。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [/\bSG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{30,64}\b/g]
    },
    {
      id: 'npm-token', name: 'npm 访问令牌', category: 'credential', severity: 'critical',
      description: '疑似 npm Access Token，泄露后可能被用于发布恶意包或读取私有包。',
      suggestion: '立即在 npm 网站吊销该令牌，检查已发布版本与维护者变更，启用双因素认证。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [/\bnpm_[A-Za-z0-9]{36}\b/g]
    },
    {
      id: 'discord-webhook', name: 'Discord Webhook 地址', category: 'credential', severity: 'high',
      description: '疑似 Discord Webhook URL，泄露后可向对应频道发送任意消息。',
      suggestion: '在 Discord 频道设置中删除并重新创建 Webhook，避免把 Webhook 地址写入前端代码。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [/https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{5,25}\/[A-Za-z0-9_-]{20,}/gi],
      mask: maskDiscord
    },
    {
      id: 'telegram-bot-token', name: 'Telegram Bot Token', category: 'credential', severity: 'high',
      description: '疑似 Telegram Bot Token，泄露后可控制机器人并读取消息。',
      suggestion: '立即通过 BotFather 撤销该 Token 并重新生成，检查机器人管理权限。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [/\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g],
      mask: maskTelegram
    },
    {
      id: 'jwt', name: 'JWT 令牌', category: 'credential', severity: 'high',
      description: '页面或地址中出现 JSON Web Token，可能泄露会话身份或接口访问权限。',
      suggestion: '确认该令牌是否仍有效；避免在前端硬编码或通过 URL 传递 JWT，必要时缩短有效期并吊销。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g],
      pass: validJwt,
      mask: function (raw) { return raw.slice(0, 6) + '••••' + raw.slice(-4); }
    },
    {
      id: 'bearer-token', name: 'Bearer 令牌', category: 'credential', severity: 'high',
      description: '代码或配置中出现 Bearer 令牌，可能被直接用于调用后端接口。',
      suggestion: '确认令牌是否有效并尽快轮换；避免在前端代码中硬编码访问令牌。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      secretValue: function (raw) { return String(raw).replace(/^Bearer\s+/i, ''); },
      patterns: [/\bBearer\s+[A-Za-z0-9._~+\/-]{20,}={0,2}/g],
      mask: maskBearer
    },
    {
      id: 'basic-auth-url', name: 'URL 中携带账号密码', category: 'credential', severity: 'critical',
      description: 'URL 中直接包含 HTTP Basic 认证凭据（user:pass@host）。',
      suggestion: '立即移除 URL 中的凭据并修改对应账号密码，改用请求头或安全的后端鉴权方式。',
      scopes: ['html', 'urls', 'pageUrl'], remember: true,
      patterns: [/\bhttps?:\/\/[^\/\s:@'"<>]+:[^\/\s:@'"<>]+@[^\s\/'"<>]+/gi],
      mask: maskConn
    },
    {
      id: 'db-connection-string', name: '数据库连接串', category: 'credential', severity: 'critical',
      description: '疑似包含账号密码的数据库 / 消息队列连接串，泄露后可能直接访问数据存储。',
      suggestion: '立即轮换数据库口令，限制数据库网络访问来源，将连接串迁移到服务端配置或密钥管理服务。',
      scopes: ['html', 'headers', 'pageUrl'], remember: true,
      patterns: [
        /\b(?:mysql|mariadb|postgres(?:ql)?|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|oracle):\/\/[^\s"'<>@\/]{1,64}:[^\s"'<>@\/]{1,80}@[^\s"'<>]+/gi,
        /\bjdbc:[a-z0-9]+:\/\/[^\s"'<>]{1,300}?[?&;](?:password|passwd|pwd)=[^\s&;"'<>]{1,80}/gi
      ],
      mask: maskConn
    },
    {
      id: 'hardcoded-secret', name: '疑似硬编码凭据', category: 'credential', severity: 'high',
      description: '代码或页面配置中疑似出现硬编码的密码、密钥或令牌赋值（已排除常见占位符与样式值）。',
      suggestion: '确认该值是否为真实凭据；如为敏感密钥请立即轮换，并迁移到后端配置或密钥管理服务。',
      scopes: ['html', 'pageUrl'], skipIfSeen: true,
      patterns: [/\b(?:password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|access[_-]?key[_-]?secret)\b\s*["']?\s*[:=]\s*["']([^"'\s<>]{6,120})["']/gi],
      pass: function (raw) {
        const m = /[:=]\s*["']?([^"'\s<>]+)/.exec(raw);
        return !!m && !isPlaceholder(m[1]);
      },
      secretValue: function (raw) { const m = /[:=]\s*["']?([^"'\s<>]+)/.exec(raw); return m ? m[1] : raw; },
      dedupeKey: function (raw) { const m = /[:=]\s*["']?([^"'\s<>]+)/.exec(raw); return m ? m[1] : raw; },
      mask: maskAssignment
    },

    /* ==================== 个人信息 ==================== */
    {
      id: 'cn-id-card', name: '居民身份证号', category: 'personal', severity: 'high',
      description: '疑似中国大陆居民身份证号（已通过校验位验证），属于敏感个人信息。',
      suggestion: '确认页面是否必须展示完整证件号；建议脱敏展示（如仅保留首尾）、限制访问权限，避免被缓存或采集。',
      scopes: ['html'], patterns: [/(?<![0-9A-Za-z])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![0-9A-Za-z])/g],
      pass: validCnId, mask: maskId
    },
    {
      id: 'bank-card', name: '疑似银行卡号', category: 'personal', severity: 'high',
      description: '疑似银行卡号（16–19 位且通过 Luhn 校验），可能为测试数据或未脱敏的支付信息。',
      suggestion: '确认是否为真实卡号；前端展示与日志中应脱敏（仅保留前 4 后 4 位），避免留存完整卡号与 CVV。',
      scopes: ['html'], patterns: [/(?<!\d)(?:4\d{15}(?:\d{3})?|5[1-5]\d{14}(?:\d{2})?|62\d{14,17}|3[47]\d{13})(?!\d)/g],
      pass: validBankCard, mask: maskCard
    },
    {
      id: 'email', name: '邮箱地址', category: 'personal', severity: 'low',
      description: '页面中出现邮箱地址，可能为公开联系方式或内部人员邮箱。',
      suggestion: '确认是否属于需要保护的个人信息；非必要展示时建议脱敏或改为表单收集，减少被爬虫收集的风险。',
      scopes: ['html', 'pageUrl'], patterns: [/[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/g],
      pass: validEmail, mask: maskEmail
    },
    {
      id: 'cn-mobile', name: '手机号码', category: 'personal', severity: 'low',
      description: '页面中出现中国大陆手机号，可能为公开联系方式或未脱敏的用户信息。',
      suggestion: '确认是否属于公开联系信息；若涉及用户个人信息，建议脱敏展示并评估合规风险。',
      scopes: ['html'], patterns: [/(?<!\d)1[3-9]\d{9}(?!\d)/g],
      mask: maskPhone
    },

    /* ==================== 暴露面与配置 ==================== */
    {
      id: 'source-map', name: 'Source Map 引用', category: 'exposure', severity: 'medium',
      description: '页面引用了前端 Source Map（.map 或 sourceMappingURL），若可访问可能泄露完整前端源码与注释。',
      suggestion: '生产环境关闭 Source Map 或仅上传到错误监控平台，移除构建产物中的 sourceMappingURL 注释。',
      scopes: ['html', 'urls'],
      patterns: [/[#@]\s*sourceMappingURL=\s*([^\s*'"<>]+)/g, /[A-Za-z0-9._-]*\.(?:js|css)\.map(?:[?#]|$)/gi],
      mask: function (raw) { return maskField(raw); }
    },
    {
      id: 'git-exposure', name: '版本控制目录引用', category: 'exposure', severity: 'medium',
      description: '页面或地址中出现 .git / .svn 等版本控制文件引用，若可访问可能泄露源码与历史。',
      suggestion: '验证对应路径是否可被公网访问；在 Web 服务器或网关层拒绝访问 .git、.svn、.hg 等目录。',
      scopes: ['html', 'urls'],
      patterns: [/\/(?:\.git\/(?:config|HEAD|index|logs|refs|packed-refs)|\.svn\/entries|\.hg\/requires)\b/gi],
      mask: function (raw) { return maskField(raw); }, maxHits: 4
    },
    {
      id: 'sensitive-file', name: '敏感文件链接', category: 'exposure', severity: 'medium',
      description: '页面或地址中引用 .env、备份文件、压缩包、证书私钥等敏感文件，需确认是否可被直接下载。',
      suggestion: '确认对应文件是否需要公开；备份、配置与密钥文件应移出 Web 根目录并限制访问。',
      scopes: ['html', 'urls'],
      patterns: [/(?:\/\.env(?:\.(?:local|production|development|prod|dev|staging|test))?|["'(=]\.env(?:\.(?:local|production|development|prod|dev|staging|test))?|[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.(?:bak|old|orig|sql|tar\.gz|tgz|zip|rar|7z|pem|key|p12|jks|keystore))(?=[?#"'\s<>)&]|$)/gi],
      mask: function (raw) { return maskField(String(raw).replace(/^["'(=]/, '')); }, maxHits: 5
    },
    {
      id: 'stack-trace', name: '异常堆栈 / 详细报错', category: 'exposure', severity: 'medium',
      description: '页面中出现异常堆栈或数据库/模板详细报错，可能泄露代码路径、框架版本与内部结构。',
      suggestion: '生产环境关闭详细错误回显，统一返回友好错误页，并将详细日志写入服务端受控日志系统。',
      scopes: ['html'],
      patterns: [
        /Traceback \(most recent call last\):/g,
        /\bat\s+(?:[A-Za-z0-9_$]+\.){2,}[A-Za-z0-9_$]+\((?:[A-Za-z0-9_$]+\.)+[A-Za-z0-9_$]+\.java:\d+\)/g,
        /\b(?:java|javax|jakarta|org\.springframework|org\.apache|org\.hibernate|com\.fasterxml)\.[A-Za-z0-9_$.]*(?:Exception|Error)\b/g,
        /\b(?:System\.(?:NullReferenceException|InvalidOperationException|ArgumentException|FormatException|Exception)|Microsoft \.NET Framework [\d.]+|Server Error in '\/' Application)\b/g,
        /\b(?:Fatal error|Parse error|Warning|Notice|Deprecated):\s[^<>\n]{0,160}\sin\s[^\s<>]{2,200}\son line \d+/gi,
        /\b(?:SQLSTATE\[[A-Z0-9]+\]|You have an error in your SQL syntax|ORA-\d{5}:|SQLite3?::?Exception|PG::[A-Za-z]+Error)/g
      ],
      mask: function (raw) { return maskField(raw, 140); }, maxHits: 4
    },
    {
      id: 'debug-flag', name: '调试开关开启', category: 'exposure', severity: 'low',
      description: '页面或内联配置中出现调试开关（如 APP_DEBUG / WP_DEBUG = true），可能扩大信息泄露面。',
      suggestion: '确认生产环境已关闭调试模式，避免错误详情与敏感配置暴露。',
      scopes: ['html'], patterns: [/\b(?:APP_DEBUG|WP_DEBUG|DEBUG)\s*[:=]\s*(?:true|1|on)\b/g],
      mask: function (raw) { return maskField(raw, 80); }, maxHits: 3
    },
    {
      id: 'url-secret-param', name: 'URL 参数携带令牌', category: 'exposure', severity: 'high',
      description: '页面或资源地址的查询参数中出现 token、api_key、password 等敏感参数，可能通过 Referer、日志或历史记录泄露。',
      suggestion: '避免在 URL 中传递长期令牌或口令；如为一次性令牌请确认有效期与绑定关系，并检查访问日志留存策略。',
      scopes: ['pageUrl', 'urls'],
      patterns: [/[?&#](?:token|access_token|refresh_token|id_token|api_key|apikey|api-key|secret|password|passwd|pwd|auth|authorization|jwt)=([^&#\s"']{8,})/gi],
      revealValue: function (raw, m) { return m && m[1] ? m[1] : raw; },
      mask: maskUrlParam
    },
    {
      id: 'url-signed-param', name: 'URL 含签名或键值参数', category: 'exposure', severity: 'medium',
      description: '页面或资源地址带有 sign、signature、key、session、code 等参数，可能为可复用签名或授权码。',
      suggestion: '确认签名参数是否绑定资源、时效与来源；避免分享含签名参数的链接，必要时缩短有效期。',
      scopes: ['pageUrl', 'urls'],
      patterns: [/[?&#](?:key|sign|signature|sig|session|sid|code)=([^&#\s"']{8,})/gi],
      revealValue: function (raw, m) { return m && m[1] ? m[1] : raw; },
      mask: maskUrlParam
    },
    {
      id: 'localstorage-secret', name: '本地存储疑似保存敏感凭据', category: 'exposure', severity: 'medium',
      description: 'localStorage / sessionStorage 中存在疑似令牌、密码或密钥相关的键名，其明文值见「会话 / 令牌 / Cookie 值」区域。',
      suggestion: '确认前端是否将长期令牌或口令写入本地存储；此类数据可被同源脚本读取，建议改用 HttpOnly Cookie 并缩短有效期。',
      scopes: ['storage'],
      patterns: [/(?:token|jwt|auth|session|passw|pwd|secret|api[_-]?key|apikey|credential|access[_-]?key|refresh|private)/i],
      mask: function (raw) { return raw; }
    },

    /* ==================== 内部信息 ==================== */
    {
      id: 'internal-ip', name: '内网 IP 地址', category: 'internal', severity: 'medium',
      description: '页面、脚本或响应头中出现私有网段 IP（10/8、172.16/12、192.168/16、169.254/16），可能泄露内网结构。',
      suggestion: '确认是否为必要的公开信息；前端代码与响应头中应避免暴露内网地址与拓扑。',
      scopes: ['html', 'urls', 'headers', 'pageUrl'],
      patterns: [/(?<![\d.])(?:10\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|192\.168\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|169\.254\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d))(?![\d.])/g],
      mask: function (raw) { return raw; }, maxHits: 5
    },
    {
      id: 'loopback', name: '环回地址 / 本地开发痕迹', category: 'internal', severity: 'low',
      description: '页面或脚本中出现 127.0.0.1，可能为遗留的本地开发配置或内部服务地址。',
      suggestion: '确认线上代码是否残留本地调试配置，清理无用的开发地址与端口。',
      scopes: ['html', 'urls', 'headers', 'pageUrl'],
      patterns: [/(?<![\d.])127\.0\.0\.1(?![\d.])/g],
      mask: function (raw) { return raw; }, maxHits: 4
    },
    {
      id: 'local-host', name: '本地 / 内网主机名', category: 'internal', severity: 'low',
      description: '页面或地址中出现 localhost、*.internal、*.local、*.corp 等内网主机名，可能泄露内部环境信息。',
      suggestion: '确认是否为遗留调试配置；生产前端与接口文档中避免出现内网主机名。',
      scopes: ['html', 'urls'],
      patterns: [/\b(?:localhost|host\.docker\.internal|[a-z0-9-]+\.(?:local|internal|corp|intranet|lan)|[a-z0-9-]+\.svc\.cluster\.local)(?::\d{2,5})?(?![.\w-])/gi],
      mask: function (raw) { return maskField(raw, 80); }, maxHits: 4
    },
    {
      id: 'cloud-bucket', name: '对象存储桶地址', category: 'internal', severity: 'medium',
      description: '页面中出现对象存储桶地址（S3 / OSS / COS / GCS / Azure Blob），需确认桶权限与列举/写入设置。',
      suggestion: '检查存储桶 ACL 与策略，关闭公共列举与匿名写入，敏感文件通过带签名的临时 URL 访问。',
      scopes: ['html', 'urls', 'pageUrl'],
      patterns: [
        /https?:\/\/[a-z0-9][a-z0-9.-]{1,62}\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com(?:\/[^\s"'<>]*)?/gi,
        /\b[a-z0-9][a-z0-9-]{1,62}\.oss-[a-z0-9-]+\.aliyuncs\.com\b/gi,
        /\b[a-z0-9][a-z0-9-]{1,62}\.cos\.[a-z0-9-]+\.myqcloud\.com\b/gi,
        /\bstorage\.googleapis\.com\/[a-z0-9._-]{3,63}/gi,
        /\b[a-z0-9]{3,24}\.blob\.core\.windows\.net\b/gi
      ],
      mask: function (raw) { return maskField(raw, 140); }, maxHits: 4
    }
  ];

  /* ==================== 可能存在的漏洞（由敏感信息发现推断，仅供参考） ==================== */

  const VULNS = {
    'hardcoded-credential': {
      name: '凭据泄露 / 未授权访问', cwe: 'CWE-798',
      desc: '页面或前端代码中暴露的密钥、令牌、账号口令可被直接用于访问对应系统或接口，造成未授权访问与数据被读写。'
    },
    'cloud-abuse': {
      name: '云资源被接管 / 费用盗用', cwe: 'CWE-798',
      desc: '云厂商 AccessKey、SecretId 或服务密钥泄露后，可被用于调用云 API 读取数据、篡改或删除资源，并产生高额费用。'
    },
    'database-exposure': {
      name: '数据库 / 缓存被直接访问', cwe: 'CWE-306',
      desc: '数据库、消息队列连接串泄露后，若数据存储可从外网访问，攻击者可直接连接并读写业务数据。'
    },
    'account-takeover': {
      name: '账户接管 / 会话劫持', cwe: 'CWE-287',
      desc: '有效的会话令牌、JWT 或 Bearer 令牌可被重放，冒充用户或管理员身份调用接口。'
    },
    'jwt-weakness': {
      name: 'JWT 校验或生命周期缺陷', cwe: 'CWE-347',
      desc: 'JWT 出现在前端或 URL 中，可能被重放或离线破解弱签名密钥；若服务端校验不严，还可能存在未验签、接受 alg=none 等问题。'
    },
    'credentials-in-url': {
      name: '凭据经 URL / 日志 / Referer 泄露', cwe: 'CWE-598',
      desc: '令牌、签名或账号密码出现在 URL 查询串中，会被浏览器历史、Referer、代理与服务器访问日志记录并扩散。'
    },
    'csrf': {
      name: '跨站请求伪造（CSRF）', cwe: 'CWE-352',
      desc: '会话 Cookie 缺少 SameSite 限制时，攻击者页面可诱导浏览器携带用户身份发起非预期请求。'
    },
    'cookie-theft': {
      name: '前端可读凭据被 XSS 窃取', cwe: 'CWE-1004',
      desc: '会话 Cookie 缺少 HttpOnly 或令牌写入本地存储时，一旦站点存在 XSS，攻击者可直接读取并窃取登录态。'
    },
    'mitm': {
      name: '明文传输 / 中间人窃听', cwe: 'CWE-319',
      desc: '会话 Cookie 未设置 Secure 或凭据在 HTTP 链路中传输，可能被同链路攻击者截获。'
    },
    'session-fixation': {
      name: '会话固定 / 会话预测', cwe: 'CWE-384',
      desc: '会话标识经 URL 传递或缺少轮换，可能被固定、预测或通过分享链接扩散。'
    },
    'source-leak': {
      name: '前端源码 / 注释泄露', cwe: 'CWE-540',
      desc: 'Source Map、调试注释或未压缩源码会泄露业务逻辑、接口地址、内部密钥与开发备注，为进一步攻击提供素材。'
    },
    'supply-chain': {
      name: '软件供应链被投毒', cwe: 'CWE-1357',
      desc: '代码仓库或包管理令牌泄露后，可能被用于篡改代码、发布恶意包或污染构建产物。'
    },
    'vcs-leak': {
      name: '版本控制仓库泄露', cwe: 'CWE-527',
      desc: '.git / .svn 等目录可被访问时，可还原完整源码、提交历史与历史凭据。'
    },
    'sensitive-file-exposure': {
      name: '敏感文件可被下载', cwe: 'CWE-538',
      desc: '.env、备份文件、证书私钥、压缩包等若可被直接下载，可能导致配置与凭据整体泄露。'
    },
    'error-info-disclosure': {
      name: '详细报错 / 调试信息泄露', cwe: 'CWE-209',
      desc: '异常堆栈与详细报错暴露代码路径、框架版本、SQL 语句与内网结构，并可能提示 SQL 注入等注入点的存在。'
    },
    'info-disclosure': {
      name: '内部信息泄露（攻击面测绘）', cwe: 'CWE-497',
      desc: '内网 IP、内部主机名、对象存储地址等信息可帮助攻击者绘制内网拓扑、寻找 SSRF 或横向移动目标。'
    },
    'ssrf': {
      name: '服务端请求伪造（SSRF）线索', cwe: 'CWE-918',
      desc: '页面暴露内网地址或内部服务域名，若站点的图片/文件抓取、Webhook、代理等功能未做限制，可能被用于访问内网。'
    },
    'bucket-exposure': {
      name: '对象存储桶公开读写 / 列举', cwe: 'CWE-732',
      desc: '存储桶 ACL 或策略配置不当时，可能存在匿名列举、下载甚至写入覆盖，导致数据泄露或被植入恶意文件。'
    },
    'privacy-exposure': {
      name: '个人信息过度暴露（合规风险）', cwe: 'CWE-359',
      desc: '身份证号、手机号、邮箱等个人信息出现在页面中，存在被爬取与滥用的风险，并可能违反个人信息保护合规要求。'
    },
    'payment-fraud': {
      name: '支付 / 金融数据被滥用', cwe: 'CWE-359',
      desc: '卡号等支付信息泄露可能被用于盗刷、欺诈或撞库，应严格脱敏并避免在前端留存。'
    }
  };

  /* 规则 → 可能存在的漏洞（按 id 映射；未列出的规则不产生漏洞推断） */
  const RULE_VULNS = {
    'private-key': ['hardcoded-credential', 'sensitive-file-exposure'],
    'aws-access-key': ['cloud-abuse', 'hardcoded-credential'],
    'aliyun-access-key': ['cloud-abuse', 'hardcoded-credential'],
    'tencent-secret-id': ['cloud-abuse', 'hardcoded-credential'],
    'github-token': ['hardcoded-credential', 'supply-chain'],
    'gitlab-token': ['hardcoded-credential', 'supply-chain'],
    'slack-token': ['hardcoded-credential'],
    'stripe-secret-key': ['hardcoded-credential', 'payment-fraud'],
    'openai-key': ['hardcoded-credential', 'cloud-abuse'],
    'anthropic-key': ['hardcoded-credential', 'cloud-abuse'],
    'google-api-key': ['hardcoded-credential', 'cloud-abuse'],
    'google-oauth-secret': ['hardcoded-credential', 'account-takeover'],
    'sendgrid-key': ['hardcoded-credential'],
    'npm-token': ['hardcoded-credential', 'supply-chain'],
    'discord-webhook': ['hardcoded-credential'],
    'telegram-bot-token': ['hardcoded-credential'],
    'jwt': ['account-takeover', 'jwt-weakness'],
    'bearer-token': ['account-takeover'],
    'basic-auth-url': ['hardcoded-credential', 'credentials-in-url', 'mitm'],
    'db-connection-string': ['database-exposure', 'hardcoded-credential'],
    'hardcoded-secret': ['hardcoded-credential'],
    'cn-id-card': ['privacy-exposure'],
    'bank-card': ['privacy-exposure', 'payment-fraud'],
    'email': ['privacy-exposure'],
    'cn-mobile': ['privacy-exposure'],
    'source-map': ['source-leak'],
    'git-exposure': ['vcs-leak', 'source-leak'],
    'sensitive-file': ['sensitive-file-exposure', 'hardcoded-credential'],
    'stack-trace': ['error-info-disclosure'],
    'debug-flag': ['error-info-disclosure', 'info-disclosure'],
    'url-secret-param': ['credentials-in-url', 'account-takeover'],
    'url-signed-param': ['credentials-in-url', 'session-fixation'],
    'localstorage-secret': ['account-takeover', 'cookie-theft'],
    'internal-ip': ['ssrf', 'info-disclosure'],
    'loopback': ['info-disclosure', 'ssrf'],
    'local-host': ['info-disclosure', 'ssrf'],
    'cloud-bucket': ['bucket-exposure', 'info-disclosure'],
    'cookie-flags': ['cookie-theft', 'mitm', 'csrf'],
    'cookie-samesite': ['csrf'],
    'html-comment-sensitive': ['source-leak', 'info-disclosure'],
    'x-debug-header': ['error-info-disclosure', 'info-disclosure']
  };

  function vulnList(ids) {
    const out = [];
    (ids || []).forEach(function (id) {
      const v = VULNS[id];
      if (v) out.push({ id: id, name: v.name, cwe: v.cwe, desc: v.desc });
    });
    return out;
  }

  /* 特殊处理规则（Cookie 属性、注释、响应头名）的元信息，供界面与报告查询 */
  const SPECIAL_META = {
    'cookie-flags': {
      id: 'cookie-flags', name: '会话 Cookie 缺少安全属性', category: 'exposure', severity: 'medium',
      description: '会话类 Cookie 缺少 HttpOnly 或 Secure 属性，可能被页面脚本读取或在明文链路中传输。',
      suggestion: '为会话 Cookie 设置 HttpOnly、Secure（HTTPS 下）属性，并尽量缩短有效期。'
    },
    'cookie-samesite': {
      id: 'cookie-samesite', name: '会话 Cookie 缺少 SameSite', category: 'exposure', severity: 'low',
      description: '会话类 Cookie 未显式设置 SameSite 属性，跨站请求时可能被携带，增加 CSRF 风险。',
      suggestion: '按业务需要设置 SameSite=Lax 或 Strict；跨站嵌入场景使用 SameSite=None; Secure。'
    },
    'html-comment-sensitive': {
      id: 'html-comment-sensitive', name: 'HTML 注释疑似残留敏感信息', category: 'exposure', severity: 'low',
      description: 'HTML 注释中出现密码、令牌、内网、测试账号等关键词，可能残留开发调试信息。',
      suggestion: '清理上线页面中的调试注释，避免在注释中记录账号、密钥或内部地址。'
    },
    'x-debug-header': {
      id: 'x-debug-header', name: '响应头暴露内部调试 / 服务标识', category: 'exposure', severity: 'low',
      description: '响应头中出现调试令牌、内部服务或上游地址类字段，可能泄露内部架构。',
      suggestion: '在生产环境网关/应用层移除调试与内部标识类响应头。'
    }
  };

  const META = {};
  RULES.forEach(function (r) {
    META[r.id] = {
      id: r.id, name: r.name, category: r.category, severity: r.severity,
      description: r.description, suggestion: r.suggestion,
      vulns: vulnList(RULE_VULNS[r.id])
    };
  });
  Object.keys(SPECIAL_META).forEach(function (k) {
    META[k] = Object.assign({}, SPECIAL_META[k], { vulns: vulnList(RULE_VULNS[k]) });
  });

  /* ==================== HTML 路径定位（元素路径 + 行列） ==================== */

  const VOID_TAGS = { area: 1, base: 1, br: 1, col: 1, embed: 1, hr: 1, img: 1, input: 1, link: 1, meta: 1, param: 1, source: 1, track: 1, wbr: 1 };
  const RAW_TEXT_TAGS = { script: 1, style: 1, textarea: 1, title: 1 };

  const ATTR_RES = Object.create(null);
  function readAttr(tagText, name) {
    let re = ATTR_RES[name];
    if (!re) {
      re = ATTR_RES[name] = new RegExp('\\s' + name + '\\s*=\\s*(?:"([^"]*)"|\'([^\']*)\'|([^\\s"\'=<>`]+))', 'i');
    }
    const m = re.exec(tagText);
    if (!m) return '';
    return String(m[1] != null ? m[1] : m[2] != null ? m[2] : m[3]);
  }

  function cleanIdent(s, max) {
    return String(s || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, max || 40);
  }

  /* 轻量 HTML 分词：只记录开始标签的位置、闭合位置、父节点与兄弟序号，用于把命中位置映射为元素路径。
   * 不执行脚本、不构造 DOM，纯字符串扫描，带步数上限防御异常输入。 */
  function buildDomIndex(html) {
    const n = html.length;
    const nodes = [];
    const stack = [];
    const counts = Object.create(null);
    const groupSize = Object.create(null);
    let i = 0;
    let guard = 0;

    while (i < n && guard++ < 200000) {
      const lt = html.indexOf('<', i);
      if (lt < 0) break;
      if (html.substr(lt, 4) === '<!--') {
        const ce = html.indexOf('-->', lt + 4);
        i = ce < 0 ? n : ce + 3;
        continue;
      }
      const next = html.charAt(lt + 1);
      if (next === '!' || next === '?') {
        const gt = html.indexOf('>', lt + 2);
        i = gt < 0 ? n : gt + 1;
        continue;
      }
      const isClose = next === '/';
      let j = lt + (isClose ? 2 : 1);
      const ns = j;
      while (j < n) {
        const c = html.charAt(j);
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c === ':' || c === '_' || c === '-') j++;
        else break;
      }
      const tag = html.slice(ns, j).toLowerCase();
      if (!tag) { i = lt + 1; continue; }

      // 找到标签结束的 '>'，跳过属性引号中的内容
      let k = j;
      let quote = '';
      while (k < n) {
        const ch = html.charAt(k);
        if (quote) { if (ch === quote) quote = ''; }
        else if (ch === '"' || ch === "'") quote = ch;
        else if (ch === '>') break;
        k++;
      }
      if (k >= n) break;

      if (isClose) {
        i = k + 1;
        for (let s = stack.length - 1; s >= 0; s--) {
          if (nodes[stack[s]].tag === tag) {
            while (stack.length > s) nodes[stack.pop()].end = lt;
            break;
          }
        }
        continue;
      }

      const tagText = html.slice(lt, k + 1);
      const parent = stack.length ? stack[stack.length - 1] : -1;
      const pkey = parent + '|' + tag;
      counts[pkey] = (counts[pkey] || 0) + 1;
      const id = cleanIdent(readAttr(tagText, 'id'), 32);
      const clsRaw = readAttr(tagText, 'class');
      const classes = clsRaw
        ? clsRaw.split(/\s+/).map(function (c) { return cleanIdent(c, 24); }).filter(Boolean).slice(0, 2)
        : [];
      let seg = tag;
      if (id) seg += '#' + id;
      if (classes.length) seg += '.' + classes.join('.');

      const idx = nodes.length;
      nodes.push({
        start: lt, end: n, tag: tag, parent: parent,
        seg: seg, nth: counts[pkey], hasId: !!id, group: pkey
      });
      groupSize[pkey] = counts[pkey];

      // 按 HTML 解析规则：仅空元素（br/img/meta 等）与 svg/math 外部命名空间元素支持自闭合；
      // 普通元素（含 script）上的 "/>" 会被浏览器当作开始标签处理，此处保持一致
      let inForeign = tag === 'svg' || tag === 'math';
      if (!inForeign) {
        for (let s = stack.length - 1; s >= 0; s--) {
          const st = nodes[stack[s]].tag;
          if (st === 'svg' || st === 'math') { inForeign = true; break; }
        }
      }
      const selfClose = VOID_TAGS[tag] === 1 || (inForeign && /\/\s*>$/.test(tagText));
      if (!selfClose) {
        stack.push(idx);
        if (RAW_TEXT_TAGS[tag] === 1) {
          // script/style/textarea/title 内容按原始文本处理，直接跳到闭合标签
          const re = new RegExp('<\\/' + tag + '(?:\\s|>|/)', 'ig');
          re.lastIndex = k + 1;
          const mm = re.exec(html);
          i = mm ? mm.index : n;
          continue;
        }
      }
      i = k + 1;
    }

    // 同名兄弟多于一个且无 id 时补充 :nth-of-type，便于精确定位
    nodes.forEach(function (node) {
      if (!node.hasId && groupSize[node.group] > 1) {
        node.seg = node.seg + ':nth-of-type(' + node.nth + ')';
      }
    });
    return nodes;
  }

  function domPathAt(nodes, idx) {
    if (!nodes || !nodes.length) return '文档';
    let lo = 0;
    let hi = nodes.length - 1;
    let found = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (nodes[mid].start <= idx) { found = mid; lo = mid + 1; } else hi = mid - 1;
    }
    // 命中位置已超出最近的开始标签 → 回溯到仍包裹该位置的父元素
    while (found >= 0 && nodes[found].end <= idx) found = nodes[found].parent;
    if (found < 0) return '文档';
    const parts = [];
    while (found >= 0) { parts.push(nodes[found].seg); found = nodes[found].parent; }
    parts.reverse();
    if (parts.length > 5) parts.splice(0, parts.length - 5, '…');
    return parts.join(' > ');
  }

  function lineColText(lineIndex, idx) {
    const line = lineAt(lineIndex, idx);
    const start = lineIndex[line - 1] || 0;
    return '第 ' + line + ' 行 第 ' + (idx - start + 1) + ' 列';
  }

  /* 资源地址等长 URL 的展示：敏感参数值先脱敏，再截断，避免路径过长撑破界面 */
  function displayUrl(u, max) {
    return clip(maskUrl(String(u == null ? '' : u)), max || 180);
  }

  /* ==================== 扫描实现 ==================== */

  function buildLineIndex(text) {
    const starts = [0];
    for (let i = 0; i < text.length; i++) {
      if (text.charCodeAt(i) === 10) starts.push(i + 1);
    }
    return starts;
  }

  function lineAt(starts, idx) {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= idx) lo = mid; else hi = mid - 1;
    }
    return lo + 1;
  }

  function classifyHtmlContext(html, idx) {
    const lastOpenComment = html.lastIndexOf('<!--', idx);
    if (lastOpenComment >= 0) {
      const close = html.indexOf('-->', lastOpenComment);
      if (close === -1 || idx < close) return 'HTML 注释';
    }
    const scriptOpen = html.lastIndexOf('<script', idx);
    if (scriptOpen >= 0) {
      const scriptClose = html.indexOf('</script', scriptOpen);
      if (scriptClose === -1 || idx < scriptClose) {
        const tagEnd = html.indexOf('>', scriptOpen);
        if (tagEnd !== -1 && idx > tagEnd) return '内联脚本';
      }
    }
    const styleOpen = html.lastIndexOf('<style', idx);
    if (styleOpen >= 0) {
      const styleClose = html.indexOf('</style', styleOpen);
      if (styleClose === -1 || idx < styleClose) {
        const tagEnd = html.indexOf('>', styleOpen);
        if (tagEnd !== -1 && idx > tagEnd) return '内联样式';
      }
    }
    const lt = html.lastIndexOf('<', idx);
    const gt = html.lastIndexOf('>', idx);
    if (lt > gt) return '元素属性';
    return '页面文本';
  }

  function redactComment(body) {
    let s = String(body).replace(/\s+/g, ' ').trim();
    s = s.replace(/(password|passwd|pwd|secret|token|api[_-]?key|apikey)(\s*[:=]\s*)([^\s"'<>]+)/gi, function (m, k, sep) {
      return k + sep + '••••';
    });
    if (s.length > 140) s = s.slice(0, 140) + '…';
    return s;
  }

  function scanComments(html, lineIndex, domIndex, findings) {
    const hits = [];
    let total = 0;
    let pos = 0;
    let loops = 0;
    while (loops < 200) {
      loops++;
      const open = html.indexOf('<!--', pos);
      if (open < 0) break;
      const close = html.indexOf('-->', open + 4);
      if (close < 0) break;
      const body = html.slice(open + 4, close);
      pos = close + 3;
      if (!body || body.length > 4000) continue;
      if (!COMMENT_KEYWORDS.test(body)) continue;
      if (/sourceMappingURL=/i.test(body)) continue;
      total++;
      if (hits.length >= 4) continue;
      hits.push({
        value: redactComment(body),
        location: clip(domPathAt(domIndex, open) + ' › HTML 注释 · ' + lineColText(lineIndex, open), MAX_LOCATION_LEN)
      });
    }
    if (!hits.length) return;
    const m = SPECIAL_META['html-comment-sensitive'];
    findings.push({
      id: m.id, name: m.name, category: m.category, severity: m.severity,
      description: m.description, suggestion: m.suggestion,
      vulns: vulnList(RULE_VULNS[m.id]), count: total, hits: hits
    });
  }

  function scanCookies(headers, pageUrl, findings) {
    const lines = Array.isArray(headers['set-cookie']) ? headers['set-cookie'] : [];
    if (!lines.length) return;
    const isHttps = /^https:/i.test(String(pageUrl || ''));
    const primary = [];
    const samesite = [];
    lines.slice(0, 24).forEach(function (line) {
      const s = String(line);
      const name = s.split('=')[0].trim();
      if (!name || !SESSION_COOKIE_RE.test(name)) return;
      const attrs = ';' + s.toLowerCase();
      const lack = [];
      if (!/;\s*httponly\b/.test(attrs)) lack.push('HttpOnly');
      if (isHttps && !/;\s*secure\b/.test(attrs)) lack.push('Secure');
      if (lack.length) primary.push({ value: name + '：缺少 ' + lack.join('、'), location: '响应头 Set-Cookie › ' + name });
      if (!/;\s*samesite=/.test(attrs)) samesite.push({ value: name + '：缺少 SameSite', location: '响应头 Set-Cookie › ' + name });
    });
    if (primary.length) {
      const m = SPECIAL_META['cookie-flags'];
      findings.push({
        id: m.id, name: m.name, category: m.category, severity: m.severity,
        description: m.description, suggestion: m.suggestion,
        vulns: vulnList(RULE_VULNS[m.id]),
        count: primary.length, hits: primary.slice(0, 6)
      });
    }
    if (samesite.length) {
      const m = SPECIAL_META['cookie-samesite'];
      findings.push({
        id: m.id, name: m.name, category: m.category, severity: m.severity,
        description: m.description, suggestion: m.suggestion,
        vulns: vulnList(RULE_VULNS[m.id]),
        count: samesite.length, hits: samesite.slice(0, 6)
      });
    }
  }

  function scanHeaderNames(headers, findings) {
    const hits = [];
    Object.keys(headers).forEach(function (k) {
      if (!/^x-(?:debug-token|debug-token-link|profiler|internal-[a-z0-9-]+|backend-[a-z0-9-]+|server-ip|origin-server|upstream-(?:ip|host|addr))$/i.test(k)) return;
      const v = Array.isArray(headers[k]) ? headers[k].join(' ; ') : String(headers[k]);
      // 调试令牌 / profiler 类取值按凭据处理并脱敏；其余内部标识保留以便定位
      const isTokenLike = /debug-token|profiler|token/i.test(k);
      const shown = isTokenLike ? maskKeep(maskField(v, 110), 4, 4) : maskField(v, 110);
      if (hits.length >= 4) return;
      hits.push({ value: shown, location: '响应头 ' + k });
    });
    if (!hits.length) return;
    const m = SPECIAL_META['x-debug-header'];
    findings.push({
      id: m.id, name: m.name, category: m.category, severity: m.severity,
      description: m.description, suggestion: m.suggestion,
      vulns: vulnList(RULE_VULNS[m.id]),
      count: hits.length, hits: hits
    });
  }

  /* ==================== 会话 / 令牌 / Cookie 明文值采集 ==================== */

  const MAX_SECRET_VALUE = 2048;      // 单个值展示上限（超出截断）
  const MAX_STORAGE_ITEMS = 60;       // 每个存储区采集上限
  const MAX_COOKIE_ITEMS = 80;        // Cookie 展示上限
  const MAX_TOKEN_ITEMS = 30;         // 令牌展示上限
  const MAX_TOKEN_VALUE = 1200;

  const JWT_VALUE_RE = /^(?:Bearer\s+)?eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}$/i;
  const BEARER_VALUE_RE = /^Bearer\s+\S{12,}$/i;

  /* 在页面内容 / 地址 / 响应头中直接命中、且需要在弹窗展示明文值的规则（令牌 / 密钥类） */
  const REVEAL_RULE_IDS = {
    'aws-access-key': 1, 'aliyun-access-key': 1, 'tencent-secret-id': 1,
    'github-token': 1, 'gitlab-token': 1, 'slack-token': 1,
    'stripe-secret-key': 1, 'openai-key': 1, 'anthropic-key': 1, 'google-api-key': 1,
    'google-oauth-secret': 1, 'sendgrid-key': 1, 'npm-token': 1, 'discord-webhook': 1,
    'telegram-bot-token': 1, 'jwt': 1, 'bearer-token': 1,
    'url-secret-param': 1, 'url-signed-param': 1, 'hardcoded-secret': 1
  };

  /* 根据键名与取值判断会话 / 令牌类型，用于打标签并筛选 localStorage 中疑似会话 / 令牌的条目 */
  function secretKind(key, value) {
    const k = String(key == null ? '' : key);
    const v = String(value == null ? '' : value).trim();
    if (JWT_VALUE_RE.test(v)) return 'jwt';
    if (BEARER_VALUE_RE.test(v)) return 'bearer';
    if (/token|jwt|bearer/i.test(k)) return 'token';
    if (/sess|phpsessid|jsessionid|connect\.sid|(?:^|[_\-.])sid(?:$|[_\-.])/i.test(k)) return 'session';
    if (/auth|credential|login|passport|oauth/i.test(k)) return 'auth';
    if (/csrf|xsrf/i.test(k)) return 'csrf';
    if (/api[_-]?key|apikey|secret/i.test(k)) return 'key';
    return '';
  }

  function parseSetCookie(line) {
    const parts = String(line == null ? '' : line).split(';');
    const first = parts.shift() || '';
    const eq = first.indexOf('=');
    if (eq <= 0) return null;
    const name = first.slice(0, eq).trim();
    if (!name) return null;
    const out = {
      name: name.slice(0, 120),
      value: first.slice(eq + 1).trim().slice(0, MAX_SECRET_VALUE),
      httpOnly: false, secure: false, sameSite: '', path: '', domain: '', expires: '', maxAge: ''
    };
    parts.forEach(function (part) {
      const t = part.trim();
      if (!t) return;
      const i = t.indexOf('=');
      const k = (i < 0 ? t : t.slice(0, i)).trim().toLowerCase();
      const v = i < 0 ? '' : t.slice(i + 1).trim().slice(0, 120);
      if (k === 'httponly') out.httpOnly = true;
      else if (k === 'secure') out.secure = true;
      else if (k === 'samesite') out.sameSite = v;
      else if (k === 'path') out.path = v;
      else if (k === 'domain') out.domain = v;
      else if (k === 'expires') out.expires = v;
      else if (k === 'max-age') out.maxAge = v;
    });
    return out;
  }

  /* 合并 document.cookie（脚本可读）与 Set-Cookie 响应头（含 HttpOnly）：同名 Cookie 合并属性 */
  function collectCookieSecrets(docCookies, setCookieHeaders) {
    const list = [];
    const docList = Array.isArray(docCookies) ? docCookies : [];
    docList.forEach(function (c) {
      if (!c || typeof c !== 'object') return;
      const name = String(c.name == null ? '' : c.name).trim();
      if (!name || list.length >= MAX_COOKIE_ITEMS) return;
      list.push({
        name: name.slice(0, 120),
        value: String(c.value == null ? '' : c.value).slice(0, MAX_SECRET_VALUE),
        source: 'document.cookie',
        scriptReadable: true, fromSetCookie: false,
        httpOnly: false, secure: false, sameSite: '', path: '', domain: '', expires: '', maxAge: ''
      });
    });
    (Array.isArray(setCookieHeaders) ? setCookieHeaders : []).slice(0, 24).forEach(function (line) {
      const parsed = parseSetCookie(line);
      if (!parsed) return;
      let target = null;
      for (let i = 0; i < list.length; i++) {
        const c = list[i];
        if (c.name !== parsed.name) continue;
        if (!c.fromSetCookie) { target = c; break; }
        if (c.value === parsed.value) { target = c; break; }
      }
      if (target) {
        if (parsed.value && !target.value) target.value = parsed.value;
        ['httpOnly', 'secure', 'sameSite', 'path', 'domain', 'expires', 'maxAge'].forEach(function (k) {
          if (parsed[k]) target[k] = parsed[k];
        });
        target.fromSetCookie = true;
        target.source = target.scriptReadable ? 'document.cookie + Set-Cookie' : 'Set-Cookie';
      } else if (list.length < MAX_COOKIE_ITEMS) {
        list.push({
          name: parsed.name, value: parsed.value, source: 'Set-Cookie',
          scriptReadable: false, fromSetCookie: true,
          httpOnly: parsed.httpOnly, secure: parsed.secure, sameSite: parsed.sameSite,
          path: parsed.path, domain: parsed.domain, expires: parsed.expires, maxAge: parsed.maxAge
        });
      }
    });
    return list.slice(0, MAX_COOKIE_ITEMS).map(function (c) {
      c.kind = secretKind(c.name, c.value);
      // 会话 Cookie：由 Set-Cookie 下发且未设置 Expires / Max-Age
      c.sessionCookie = c.fromSetCookie && !c.expires && !c.maxAge;
      return c;
    });
  }

  function collectStorageSecrets(rawList, limit) {
    const out = [];
    const list = Array.isArray(rawList) ? rawList : [];
    for (let i = 0; i < list.length && out.length < limit; i++) {
      const it = list[i];
      if (!it || typeof it !== 'object') continue;
      const key = String(it.key != null ? it.key : (it.name != null ? it.name : ''));
      if (!key) continue;
      const raw = String(it.value == null ? '' : it.value);
      const value = raw.slice(0, MAX_SECRET_VALUE);
      const kind = secretKind(key, value);
      out.push({
        key: key.slice(0, 160), value: value, kind: kind, flagged: !!kind,
        truncated: raw.length > MAX_SECRET_VALUE
      });
    }
    return out;
  }

  /* 汇总会话 / 令牌 / Cookie 明文值（仅用于本地弹窗展示；不进入历史记录、AI 摘要与复制报告） */
  function collectSecrets(input) {
    const src = input && typeof input === 'object' ? input : {};
    const headers = src.headers && typeof src.headers === 'object' ? src.headers : {};
    const sc = headers['set-cookie'];
    const setCookies = Array.isArray(sc) ? sc.map(function (x) { return String(x); }) : (sc ? [String(sc)] : []);
    const cookies = collectCookieSecrets(src.cookies, setCookies);
    const session = collectStorageSecrets(src.sessionStore, MAX_STORAGE_ITEMS);
    const localAll = collectStorageSecrets(src.localStore, MAX_STORAGE_ITEMS);
    const local = localAll.filter(function (x) { return x.flagged; });
    const tokens = [];
    const seen = Object.create(null);
    (Array.isArray(src.tokens) ? src.tokens : []).forEach(function (t) {
      if (!t || !t.value) return;
      const rawVal = String(t.value).replace(/\s+/g, ' ').trim();
      if (!rawVal) return;
      const key = rawVal.toLowerCase();
      if (seen[key]) return;
      // 同一令牌被不同规则重复命中（如 URL 参数规则与硬编码凭据规则）时，保留更精确的较短值
      for (let i = 0; i < tokens.length; i++) {
        const prev = tokens[i].value.toLowerCase();
        if (prev.length >= 8 && key.indexOf(prev) === 0) return;
      }
      seen[key] = 1;
      if (tokens.length >= MAX_TOKEN_ITEMS) return;
      tokens.push({
        id: t.id || '', name: t.name || '令牌', severity: t.severity || 'high',
        value: rawVal.slice(0, MAX_TOKEN_VALUE),
        location: clip(String(t.location || ''), 240)
      });
    });
    return {
      capturedAt: Date.now(),
      cookies: cookies,
      session: session,
      local: local,
      tokens: tokens,
      counts: {
        cookies: cookies.length, session: session.length, local: local.length,
        localTotal: localAll.length, tokens: tokens.length
      }
    };
  }

  /* 规则正则只编译一次并缓存：避免每次扫描 / 每条脚本地址都重复 new RegExp */
  function compiledPatterns(rule, global) {
    const key = global ? '__reGlobal' : '__reTest';
    if (!rule[key]) {
      rule[key] = (rule.patterns || []).map(function (p) {
        const rawFlags = String(p.flags || '');
        const flags = global ? (rawFlags.indexOf('g') >= 0 ? rawFlags : rawFlags + 'g') : rawFlags.replace(/g/g, '');
        return new RegExp(p.source, flags);
      });
    }
    return rule[key];
  }

  const ORDERED_RULES = RULES.filter(function (r) { return !r.skipIfSeen; })
    .concat(RULES.filter(function (r) { return r.skipIfSeen; }));

  function scan(input) {
    const src = input && typeof input === 'object' ? input : {};
    const html = String(src.html || '');
    const headers = src.headers && typeof src.headers === 'object' ? src.headers : {};
    const scripts = Array.isArray(src.scripts) ? src.scripts : [];
    const links = Array.isArray(src.links) ? src.links : [];
    const pageUrl = String(src.url || '');

    const lineIndex = buildLineIndex(html);
    const domIndex = html ? buildDomIndex(html) : null;
    const seenSecrets = new Set();
    const findings = [];
    const rawTokens = [];

    // 先扫描具体凭据规则，再扫描通用赋值规则，避免通用规则重复报告已识别的密钥
    const ordered = ORDERED_RULES;

    ordered.forEach(function (rule) {
      const hits = [];
      const seenHitValues = new Set();
      let total = 0;
      const maxHits = rule.maxHits || MAX_HITS_PER_RULE;

      function addHit(raw, location, dedupeRaw) {
        total++;
        const key = String(dedupeRaw == null ? raw : dedupeRaw).toLowerCase();
        if (seenHitValues.has(key)) return;
        if (hits.length >= maxHits) return;
        seenHitValues.add(key);
        const masked = rule.mask ? rule.mask(raw) : maskKeep(raw, 4, 4);
        hits.push({ value: clip(masked, MAX_VALUE_LEN), location: clip(location, MAX_LOCATION_LEN) });
      }

      function runOnText(text, locator, fixedLoc) {
        if (!text) return;
        compiledPatterns(rule, true).forEach(function (re) {
          re.lastIndex = 0;
          let m;
          let guard = 0;
          while ((m = re.exec(text)) !== null) {
            if (m[0].length === 0) { re.lastIndex++; continue; }
            if (++guard > 20000) break;
            const raw = m[0];
            if (rule.pass && !rule.pass(raw, m)) continue;
            const secretVal = rule.secretValue ? rule.secretValue(raw, m) : raw;
            if (rule.skipIfSeen && seenSecrets.has(String(secretVal).toLowerCase())) continue;
            if (rule.remember) seenSecrets.add(String(secretVal).toLowerCase());
            const loc = fixedLoc || locator(m.index);
            addHit(raw, loc, rule.dedupeKey ? rule.dedupeKey(raw, m) : null);
            if (REVEAL_RULE_IDS[rule.id]) {
              const shown = rule.revealValue ? rule.revealValue(raw, m) : (rule.secretValue ? rule.secretValue(raw, m) : raw);
              rawTokens.push({
                id: rule.id, name: rule.name, severity: rule.severity,
                value: String(shown == null ? raw : shown), location: loc
              });
            }
          }
        });
      }

      const scopes = rule.scopes || [];

      if (scopes.indexOf('html') >= 0) {
        runOnText(html, function (idx) {
          return clip(
            domPathAt(domIndex, idx) + ' › ' + classifyHtmlContext(html, idx) + ' · ' + lineColText(lineIndex, idx),
            MAX_LOCATION_LEN
          );
        });
      }
      if (scopes.indexOf('pageUrl') >= 0 && pageUrl) {
        runOnText(pageUrl, null, '页面 URL › ' + displayUrl(pageUrl, 180));
      }
      if (scopes.indexOf('urls') >= 0 && (scripts.length || links.length)) {
        scripts.forEach(function (u, i) {
          runOnText(String(u), null, '脚本 URL #' + (i + 1) + ' › ' + displayUrl(u, 170));
        });
        links.forEach(function (u, i) {
          runOnText(String(u), null, '链接 URL #' + (i + 1) + ' › ' + displayUrl(u, 170));
        });
      }
      if (scopes.indexOf('headers') >= 0) {
        Object.keys(headers).forEach(function (k) {
          if (k === 'set-cookie') return;
          const v = Array.isArray(headers[k]) ? headers[k].join(' ; ') : String(headers[k]);
          runOnText(v, null, '响应头 ' + k);
        });
      }
      if (scopes.indexOf('storage') >= 0) {
        const list = Array.isArray(src.storageKeys) ? src.storageKeys : [];
        list.forEach(function (key) {
          const rawKey = String(key).replace(/^(?:local|session):/, '');
          const path = (String(key).indexOf('session:') === 0 ? 'sessionStorage' : 'localStorage') +
            '["' + rawKey.replace(/["\\]/g, '\\$&') + '"]';
          const hit = compiledPatterns(rule, false).some(function (re) { return re.test(rawKey); });
          if (!hit) return;
          if (rule.pass && !rule.pass(rawKey)) return;
          addHit(rawKey, path, rawKey);
        });
      }

      if (!hits.length) return;
      findings.push({
        id: rule.id, name: rule.name, category: rule.category, severity: rule.severity,
        description: rule.description, suggestion: rule.suggestion,
        vulns: vulnList(RULE_VULNS[rule.id]),
        count: total, hits: hits
      });
    });

    scanComments(html, lineIndex, domIndex, findings);
    scanCookies(headers, pageUrl, findings);
    scanHeaderNames(headers, findings);

    const sevRank = {};
    SEVERITIES.forEach(function (s) { sevRank[s.id] = s.rank; });
    findings.sort(function (a, b) {
      if (sevRank[a.severity] !== sevRank[b.severity]) return sevRank[a.severity] - sevRank[b.severity];
      if (b.count !== a.count) return b.count - a.count;
      return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
    });

    const stats = { count: findings.length, critical: 0, high: 0, medium: 0, low: 0, totalHits: 0 };
    findings.forEach(function (f) {
      if (stats[f.severity] != null) stats[f.severity]++;
      stats.totalHits += f.count;
    });

    // 可能存在的漏洞：按漏洞类型聚合，严重级取关联发现中的最高级
    const vulnMap = {};
    findings.forEach(function (f) {
      (f.vulns || []).forEach(function (v) {
        let item = vulnMap[v.id];
        if (!item) {
          item = vulnMap[v.id] = {
            id: v.id, name: v.name, cwe: v.cwe, desc: v.desc,
            severity: 'low', count: 0, hits: 0, related: []
          };
        }
        item.count++;
        item.hits += f.count || 0;
        if (sevRank[f.severity] < sevRank[item.severity]) item.severity = f.severity;
        if (item.related.length < 6 && item.related.indexOf(f.name) < 0) item.related.push(f.name);
      });
    });
    const vulns = Object.keys(vulnMap).map(function (k) { return vulnMap[k]; }).sort(function (a, b) {
      if (sevRank[a.severity] !== sevRank[b.severity]) return sevRank[a.severity] - sevRank[b.severity];
      if (b.hits !== a.hits) return b.hits - a.hits;
      return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
    });

    // 会话 / 令牌 / Cookie 明文值（仅本地弹窗展示，独立于脱敏后的 findings）
    const secrets = collectSecrets({
      cookies: src.cookies,
      sessionStore: src.sessionStore,
      localStore: src.localStore,
      headers: headers,
      tokens: rawTokens
    });

    return { scannedAt: Date.now(), findings: findings, stats: stats, vulns: vulns, secrets: secrets };
  }

  root.SensitiveRules = {
    SEVERITIES: SEVERITIES,
    CATEGORIES: CATEGORIES,
    RULES: RULES,
    VULNS: VULNS,
    RULE_VULNS: RULE_VULNS,
    vulnsFor: function (id) { return vulnList(RULE_VULNS[id]); },
    meta: function (id) { return META[id] || null; },
    maskUrl: maskUrl,
    scan: scan
  };
})(typeof globalThis !== 'undefined' ? globalThis : self);
