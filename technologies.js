/* 技术指纹数据库 — Wappalyzer 风格（纯本地静态数据，不联网）
 *
 * 数据结构参考 Wappalyzer technologies.json 的设计思路，字段语义：
 *   name / cats / description / website / color / icon  — 展示信息；cats 为分类 id 数组，首个为主分类
 *   implies  — 命中本技术时同时推断出的技术（如 WordPress ⇒ PHP、MySQL）
 *   excludes — 命中本技术时排除的冲突技术（如 Wix ⇒ 不可能是 WordPress）
 *   version  — 版本模板，使用匹配正则的捕获组（\\1 … \\9），如 'nginx(?:/([\\d.]+))?' + '\\1'
 *   headers  — { 响应头名: 模式 }，'*' 表示扫描全部响应头；对响应头的值做正则匹配
 *   cookies  — [ 模式 ]，对 Cookie 名称做正则匹配（扩展不读取 Cookie 值）
 *   meta     — { meta 名称: 模式 }，'*' 表示扫描全部 meta；对 content 做匹配
 *   js       — { 全局变量路径: 值模式 }，在页面 MAIN world 只读探测；模式为空串表示仅判断是否存在
 *   jsNames  — [ 模式 ]，对探测到的全局变量名做正则匹配
 *   scriptSrc / linkSrc — [ 模式 ]，对脚本 / 样式与链接资源地址做匹配
 *   dom      — [ CSS 选择器 ]，在页面中只读执行 querySelector 判断是否存在
 *   domFlags — [ 模式 ]，对内容脚本在隔离环境收集的 DOM 特征标记做匹配
 *   url / html / any — [ 模式 ]，对页面地址 / 已渲染 HTML / 全部已采集文本做匹配
 *
 * 模式可以是字符串（正则源码，忽略大小写），也可以是 { re, w }（w 为该条指纹的权重，默认按来源取值）。
 */
(function (root) {
  'use strict';

  const CATEGORIES = [
  {
    "id": "web-servers",
    "label": "Web 服务器",
    "wapp": "Web servers",
    "color": "#2563eb",
    "bg": "#eff6ff"
  },
  {
    "id": "proxies",
    "label": "反向代理 / 网关",
    "wapp": "Reverse proxies",
    "color": "#1d4ed8",
    "bg": "#eff6ff"
  },
  {
    "id": "cdn",
    "label": "CDN",
    "wapp": "CDN",
    "color": "#0ea5e9",
    "bg": "#f0f9ff"
  },
  {
    "id": "load-balancers",
    "label": "负载均衡",
    "wapp": "Load balancers",
    "color": "#0369a1",
    "bg": "#f0f9ff"
  },
  {
    "id": "caching",
    "label": "缓存",
    "wapp": "Caching",
    "color": "#0891b2",
    "bg": "#ecfeff"
  },
  {
    "id": "hosting",
    "label": "托管 / 云平台",
    "wapp": "Hosting",
    "color": "#0284c7",
    "bg": "#f0f9ff"
  },
  {
    "id": "iaas",
    "label": "基础设施即服务",
    "wapp": "IaaS",
    "color": "#0f766e",
    "bg": "#f0fdfa"
  },
  {
    "id": "security",
    "label": "安全",
    "wapp": "Security",
    "color": "#dc2626",
    "bg": "#fef2f2"
  },
  {
    "id": "programming-languages",
    "label": "编程语言 / 运行时",
    "wapp": "Programming languages",
    "color": "#7c3aed",
    "bg": "#f5f3ff"
  },
  {
    "id": "web-frameworks",
    "label": "Web 框架",
    "wapp": "Web frameworks",
    "color": "#0891b2",
    "bg": "#ecfeff"
  },
  {
    "id": "cms",
    "label": "内容管理系统",
    "wapp": "CMS",
    "color": "#0d9488",
    "bg": "#f0fdfa"
  },
  {
    "id": "ecommerce",
    "label": "电子商务",
    "wapp": "Ecommerce",
    "color": "#059669",
    "bg": "#ecfdf5"
  },
  {
    "id": "ssg",
    "label": "静态站点生成器",
    "wapp": "Static site generators",
    "color": "#14b8a6",
    "bg": "#f0fdfa"
  },
  {
    "id": "js-frameworks",
    "label": "JavaScript 框架",
    "wapp": "JavaScript frameworks",
    "color": "#ea580c",
    "bg": "#fff7ed"
  },
  {
    "id": "js-libraries",
    "label": "JavaScript 库",
    "wapp": "JavaScript libraries",
    "color": "#f97316",
    "bg": "#fff7ed"
  },
  {
    "id": "ui-frameworks",
    "label": "用户界面（UI）框架",
    "wapp": "UI frameworks",
    "color": "#e11d48",
    "bg": "#fff1f2"
  },
  {
    "id": "font-scripts",
    "label": "字体脚本",
    "wapp": "Font scripts",
    "color": "#d97706",
    "bg": "#fffbeb"
  },
  {
    "id": "build-tools",
    "label": "构建工具",
    "wapp": "Build tools",
    "color": "#a16207",
    "bg": "#fefce8"
  },
  {
    "id": "databases",
    "label": "数据库",
    "wapp": "Databases",
    "color": "#4f46e5",
    "bg": "#eef2ff"
  },
  {
    "id": "tag-managers",
    "label": "标签管理器",
    "wapp": "Tag managers",
    "color": "#db2777",
    "bg": "#fdf2f8"
  },
  {
    "id": "analytics",
    "label": "分析工具",
    "wapp": "Analytics",
    "color": "#be185d",
    "bg": "#fdf2f8"
  },
  {
    "id": "browser-fingerprinting",
    "label": "浏览器指纹识别",
    "wapp": "Browser fingerprinting",
    "color": "#9333ea",
    "bg": "#faf5ff"
  },
  {
    "id": "advertising",
    "label": "广告像素",
    "wapp": "Advertising",
    "color": "#c026d3",
    "bg": "#fdf4ff"
  },
  {
    "id": "payment-processors",
    "label": "支付处理器",
    "wapp": "Payment processors",
    "color": "#ca8a04",
    "bg": "#fefce8"
  },
  {
    "id": "architecture",
    "label": "架构与部署特征",
    "wapp": "Architecture",
    "color": "#059669",
    "bg": "#ecfdf5"
  }
];

  const TECHNOLOGIES = {
  "nginx": {
    "name": "Nginx",
    "cats": [
      "web-servers"
    ],
    "description": "高性能 Web 服务器 / 反向代理",
    "website": "https://nginx.org",
    "color": "#009639",
    "version": "\\1",
    "headers": {
      "server": "nginx(?:/([\\d.]+))?",
      "x-powered-by": [
        {
          "re": "nginx",
          "w": 2
        }
      ],
      "x-nginx-cache": [
        ".+"
      ],
      "*": [
        {
          "re": "nginx",
          "w": 0.5
        }
      ]
    }
  },
  "openresty": {
    "name": "OpenResty",
    "cats": [
      "web-servers"
    ],
    "description": "基于 Nginx + Lua 的 Web 平台",
    "website": "https://openresty.org",
    "color": "#00a86b",
    "implies": [
      "nginx",
      "lua"
    ],
    "version": "\\1",
    "headers": {
      "server": "openresty(?:/([\\d.]+))?",
      "*": [
        {
          "re": "openresty",
          "w": 2
        }
      ]
    }
  },
  "tengine": {
    "name": "Tengine",
    "cats": [
      "web-servers"
    ],
    "description": "阿里巴巴基于 Nginx 的发行版",
    "website": "https://tengine.taobao.org",
    "color": "#ff6a00",
    "implies": [
      "nginx"
    ],
    "version": "\\1",
    "headers": {
      "server": "tengine(?:/([\\d.]+))?"
    }
  },
  "apache": {
    "name": "Apache HTTP Server",
    "cats": [
      "web-servers"
    ],
    "description": "Apache httpd Web 服务器",
    "website": "https://httpd.apache.org",
    "color": "#d22128",
    "version": "\\1",
    "headers": {
      "server": "apache(?!-coyote)(?!-tomcat)(?:/([\\d.]+))?",
      "x-powered-by": [
        {
          "re": "apache",
          "w": 2
        }
      ],
      "*": [
        {
          "re": "mod_rewrite|mod_jk|mod_php",
          "w": 0.5
        }
      ]
    }
  },
  "litespeed": {
    "name": "LiteSpeed",
    "cats": [
      "web-servers"
    ],
    "description": "高性能商业 Web 服务器",
    "website": "https://www.litespeedtech.com",
    "color": "#0073bc",
    "version": "\\1",
    "headers": {
      "server": "litespeed(?:/([\\d.]+))?",
      "x-litespeed-cache": [
        ".+"
      ],
      "*": [
        {
          "re": "ls-cache|litespeed",
          "w": 0.5
        }
      ]
    }
  },
  "iis": {
    "name": "Microsoft IIS",
    "cats": [
      "web-servers"
    ],
    "description": "微软 Internet Information Services",
    "website": "https://www.iis.net",
    "color": "#0078d4",
    "version": "\\1",
    "headers": {
      "server": "microsoft-iis(?:/([\\d.]+))?",
      "x-powered-by": [
        {
          "re": "asp\\.net",
          "w": 1
        }
      ],
      "x-aspnet-version": [
        {
          "re": ".+",
          "w": 2
        }
      ]
    }
  },
  "caddy": {
    "name": "Caddy",
    "cats": [
      "web-servers"
    ],
    "description": "自动 HTTPS 的 Go 语言 Web 服务器",
    "website": "https://caddyserver.com",
    "color": "#1f88c0",
    "version": "\\1",
    "headers": {
      "server": "caddy(?:/([\\d.]+))?",
      "*": [
        {
          "re": "caddy",
          "w": 0.5
        }
      ]
    }
  },
  "tomcat": {
    "name": "Apache Tomcat",
    "cats": [
      "web-servers"
    ],
    "description": "Java Servlet 容器",
    "website": "https://tomcat.apache.org",
    "color": "#f8dc75",
    "implies": [
      "java"
    ],
    "version": "\\1",
    "headers": {
      "server": "(?:apache-coyote|tomcat)(?:/([\\d.]+))?"
    },
    "cookies": {
      "re": "^JSESSIONID$",
      "w": 0.5
    },
    "html": {
      "re": "apache tomcat\\/\\d|tomcat web application manager",
      "w": 2
    }
  },
  "jetty": {
    "name": "Eclipse Jetty",
    "cats": [
      "web-servers"
    ],
    "description": "Java 嵌入式 Servlet 容器",
    "website": "https://eclipse.dev/jetty/",
    "color": "#fc390e",
    "implies": [
      "java"
    ],
    "version": "\\1",
    "headers": {
      "server": "jetty(?:\\(?v?([\\d.]+))?"
    }
  },
  "undertow": {
    "name": "Undertow",
    "cats": [
      "web-servers"
    ],
    "description": "JBoss / WildFly 的 Java Web 服务器",
    "website": "https://undertow.io",
    "color": "#d22128",
    "implies": [
      "java"
    ],
    "headers": {
      "server": [
        "undertow"
      ]
    }
  },
  "haproxy": {
    "name": "HAProxy",
    "cats": [
      "load-balancers"
    ],
    "description": "高可用 TCP/HTTP 负载均衡器",
    "website": "https://www.haproxy.org",
    "color": "#106da9",
    "version": "\\1",
    "headers": {
      "server": "haproxy(?:/([\\d.]+))?",
      "*": [
        {
          "re": "x-haproxy|haproxy",
          "w": 0.5
        }
      ]
    }
  },
  "varnish": {
    "name": "Varnish Cache",
    "cats": [
      "caching"
    ],
    "description": "HTTP 反向代理缓存 / CDN",
    "website": "https://varnish-cache.org",
    "color": "#1e6bb8",
    "headers": {
      "x-varnish": [
        ".+"
      ],
      "via": [
        {
          "re": "varnish",
          "w": 2
        }
      ],
      "server": [
        "varnish"
      ]
    }
  },
  "envoy": {
    "name": "Envoy",
    "cats": [
      "proxies"
    ],
    "description": "云原生服务网格代理",
    "website": "https://www.envoyproxy.io",
    "color": "#e13f8c",
    "headers": {
      "server": [
        "envoy"
      ],
      "*": [
        {
          "re": "x-envoy-",
          "w": 2
        }
      ]
    }
  },
  "traefik": {
    "name": "Traefik",
    "cats": [
      "proxies"
    ],
    "description": "云原生边缘路由器 / 反向代理",
    "website": "https://traefik.io",
    "color": "#24a1c1",
    "headers": {
      "server": [
        "traefik"
      ],
      "*": [
        {
          "re": "x-traefik",
          "w": 2
        }
      ]
    }
  },
  "kong": {
    "name": "Kong Gateway",
    "cats": [
      "proxies"
    ],
    "description": "API 网关中间件",
    "website": "https://konghq.com",
    "color": "#002659",
    "headers": {
      "server": [
        "kong"
      ],
      "*": [
        {
          "re": "x-kong-",
          "w": 2
        }
      ]
    }
  },
  "squid": {
    "name": "Squid",
    "cats": [
      "proxies"
    ],
    "description": "缓存代理服务器",
    "website": "http://www.squid-cache.org",
    "color": "#0b6fb8",
    "headers": {
      "server": [
        "squid"
      ],
      "via": [
        {
          "re": "squid",
          "w": 2
        }
      ]
    }
  },
  "cloudflare": {
    "name": "Cloudflare",
    "cats": [
      "cdn"
    ],
    "description": "CDN / DNS / WAF 云平台",
    "website": "https://www.cloudflare.com",
    "color": "#f38020",
    "headers": {
      "cf-ray": [
        ".+"
      ],
      "server": [
        "cloudflare"
      ],
      "cf-cache-status": [
        {
          "re": ".+",
          "w": 2
        }
      ]
    },
    "cookies": {
      "re": "^__cf_bm$|^_cf_|cf_clearance",
      "w": 2
    },
    "html": {
      "re": "\\/cdn-cgi\\/",
      "w": 2
    }
  },
  "akamai": {
    "name": "Akamai",
    "cats": [
      "cdn"
    ],
    "description": "企业级 CDN / 边缘计算平台",
    "website": "https://www.akamai.com",
    "color": "#009cde",
    "headers": {
      "server": [
        "akamai"
      ],
      "*": [
        {
          "re": "x-akamai|akamai-",
          "w": 2
        }
      ],
      "via": [
        {
          "re": "akamai",
          "w": 2
        }
      ]
    }
  },
  "fastly": {
    "name": "Fastly",
    "cats": [
      "cdn"
    ],
    "description": "边缘云 CDN 服务",
    "website": "https://www.fastly.com",
    "color": "#ff282d",
    "headers": {
      "server": [
        "fastly"
      ],
      "x-fastly-request-id": [
        ".+"
      ],
      "*": [
        {
          "re": "fastly",
          "w": 1
        }
      ]
    }
  },
  "cloudfront": {
    "name": "Amazon CloudFront",
    "cats": [
      "cdn"
    ],
    "description": "AWS 内容分发网络",
    "website": "https://aws.amazon.com/cloudfront/",
    "color": "#ff9900",
    "headers": {
      "server": [
        "cloudfront"
      ],
      "x-amz-cf-id": [
        ".+"
      ],
      "via": [
        {
          "re": "cloudfront",
          "w": 2
        }
      ]
    }
  },
  "aws-alb": {
    "name": "AWS ELB / ALB",
    "cats": [
      "load-balancers"
    ],
    "description": "AWS 弹性负载均衡",
    "website": "https://aws.amazon.com/elasticloadbalancing/",
    "color": "#ff9900",
    "headers": {
      "server": [
        "aws elb|awselb"
      ]
    },
    "cookies": {
      "re": "^AWSALB|^AWSALBCORS",
      "w": 3
    }
  },
  "gfe": {
    "name": "Google Frontend",
    "cats": [
      "hosting"
    ],
    "description": "谷歌云前端负载均衡与边缘接入",
    "website": "https://cloud.google.com/",
    "color": "#4285f4",
    "headers": {
      "server": [
        "^gfe$"
      ],
      "x-cloud-trace-context": [
        {
          "re": ".+",
          "w": 2
        }
      ],
      "via": [
        {
          "re": "google frontend",
          "w": 2
        }
      ]
    },
    "implies": [
      "gcp"
    ]
  },
  "azure": {
    "name": "Microsoft Azure",
    "cats": [
      "iaas",
      "hosting"
    ],
    "description": "微软 Azure 云（Front Door、App Service、Blob 存储等）",
    "website": "https://azure.microsoft.com",
    "color": "#0078d4",
    "headers": {
      "*": [
        {
          "re": "x-azure-ref|x-azure-sid|azurefrontdoor",
          "w": 2
        }
      ],
      "server": [
        "azure"
      ]
    },
    "cookies": [
      "^arraffinity"
    ],
    "scriptSrc": [
      {
        "re": "azureedge\\.net|azurewebsites\\.net|azurestaticapps\\.net|blob\\.core\\.windows\\.net|azurefd\\.net|azure-api\\.net",
        "w": 2
      }
    ],
    "linkSrc": [
      {
        "re": "azureedge\\.net|azurewebsites\\.net|azurestaticapps\\.net|blob\\.core\\.windows\\.net|azurefd\\.net|azure-api\\.net",
        "w": 2
      }
    ],
    "url": [
      {
        "re": "azurewebsites\\.net|azurestaticapps\\.net|blob\\.core\\.windows\\.net|azurefd\\.net|cloudapp\\.azure\\.com|azure-api\\.net",
        "w": 2
      }
    ]
  },
  "vercel": {
    "name": "Vercel",
    "cats": [
      "hosting"
    ],
    "description": "前端云平台 / Serverless 托管",
    "website": "https://vercel.com",
    "color": "#000000",
    "headers": {
      "server": [
        "^vercel$"
      ],
      "x-vercel-id": [
        ".+"
      ],
      "*": [
        {
          "re": "x-vercel-",
          "w": 1
        }
      ]
    }
  },
  "netlify": {
    "name": "Netlify",
    "cats": [
      "hosting"
    ],
    "description": "静态站点 / Jamstack 托管平台",
    "website": "https://www.netlify.com",
    "color": "#00c7b7",
    "headers": {
      "server": [
        "netlify|netlify-edge"
      ],
      "*": [
        "x-nf-request-id"
      ]
    }
  },
  "github-pages": {
    "name": "GitHub Pages",
    "cats": [
      "hosting"
    ],
    "description": "GitHub 静态站点托管",
    "website": "https://pages.github.com",
    "color": "#181717",
    "headers": {
      "server": [
        "github\\.com"
      ]
    }
  },
  "waf": {
    "name": "WAF / 安全中间件",
    "cats": [
      "security"
    ],
    "description": "Web 应用防火墙或安全加速层",
    "color": "#dc2626",
    "headers": {
      "*": [
        {
          "re": "x-sucuri-id|incapsula|imperva|x-waf|cf-mitigated|x-datadome|x-akamai-transformed",
          "w": 2
        }
      ]
    },
    "cookies": {
      "re": "^incap_ses_|^visid_incap_|^sucuri_cloudproxy",
      "w": 2
    },
    "html": {
      "re": "Just a moment\\.\\.\\.|Checking your browser before accessing|Attention Required! \\| Cloudflare",
      "w": 0.5
    }
  },
  "php": {
    "name": "PHP",
    "cats": [
      "programming-languages"
    ],
    "description": "服务端脚本语言",
    "website": "https://www.php.net",
    "color": "#777bb4",
    "version": "\\1",
    "headers": {
      "x-powered-by": "php(?:/([\\d.]+))?",
      "x-php-originating-script": [
        ".+"
      ]
    },
    "cookies": {
      "re": "^PHPSESSID$",
      "w": 3
    },
    "url": {
      "re": "\\.php(\\?|$|#|\\/)",
      "w": 0.5
    },
    "html": {
      "re": "<\\?php|\\.php[\"']",
      "w": 0.5
    }
  },
  "nodejs": {
    "name": "Node.js",
    "cats": [
      "programming-languages"
    ],
    "description": "JavaScript 服务端运行时",
    "website": "https://nodejs.org",
    "color": "#339933",
    "headers": {
      "x-powered-by": [
        {
          "re": "express|koa|fastify|nestjs|next\\.js|nuxt|node",
          "w": 2
        }
      ],
      "server": [
        {
          "re": "^node|express|koa",
          "w": 2
        }
      ]
    },
    "cookies": {
      "re": "^connect\\.sid$|^express\\.sid$",
      "w": 2
    },
    "jsNames": {
      "re": "^__NEXT_DATA__$|^__NUXT__$|^__sveltekit_",
      "w": 0.5
    }
  },
  "java": {
    "name": "Java / JVM",
    "cats": [
      "programming-languages"
    ],
    "description": "Java 服务端运行时",
    "website": "https://www.java.com",
    "color": "#f89820",
    "headers": {
      "x-powered-by": [
        "servlet|jsp|java|spring|jetty"
      ]
    },
    "cookies": {
      "re": "^JSESSIONID$",
      "w": 3
    },
    "url": {
      "re": "\\.jsp|\\.do|\\.action(\\?|$)",
      "w": 1
    },
    "html": {
      "re": "javax\\.servlet|jakarta\\.servlet|javax\\.faces|primefaces(?:\\.min)?\\.js|jsf(?:\\.min)?\\.js",
      "w": 1
    }
  },
  "python": {
    "name": "Python",
    "cats": [
      "programming-languages"
    ],
    "description": "Python 服务端运行时",
    "website": "https://www.python.org",
    "color": "#3776ab",
    "headers": {
      "x-powered-by": [
        "python|django|flask|wsgi|gunicorn|uvicorn"
      ],
      "server": [
        "gunicorn|uvicorn|waitress|werkzeug"
      ]
    },
    "cookies": [
      {
        "re": "^csrftoken$",
        "w": 2.5
      },
      {
        "re": "^sessionid$",
        "w": 0.9
      }
    ],
    "html": {
      "re": "csrfmiddlewaretoken|__django_admin",
      "w": 2
    }
  },
  "ruby": {
    "name": "Ruby",
    "cats": [
      "programming-languages"
    ],
    "description": "Ruby 服务端运行时",
    "website": "https://www.ruby-lang.org",
    "color": "#cc342d",
    "headers": {
      "x-powered-by": [
        "ruby|rails|puma|passenger|unicorn"
      ],
      "server": [
        {
          "re": "puma|unicorn|passenger",
          "w": 2
        }
      ],
      "x-rack-cache": [
        {
          "re": ".+",
          "w": 2
        }
      ]
    },
    "html": {
      "re": "name=\"csrf-param\"|authenticity_token",
      "w": 1
    }
  },
  "dotnet": {
    "name": "C# / ASP.NET",
    "cats": [
      "programming-languages"
    ],
    "description": ".NET 服务端运行时",
    "website": "https://dotnet.microsoft.com",
    "color": "#512bd4",
    "headers": {
      "x-aspnet-version": [
        ".+"
      ],
      "x-aspnetmvc-version": [
        ".+"
      ],
      "x-powered-by": [
        {
          "re": "asp\\.net",
          "w": 2
        }
      ]
    },
    "cookies": {
      "re": "^ASP\\.NET_SessionId$|\\.AspNetCore\\.",
      "w": 3
    },
    "url": {
      "re": "\\.aspx|\\.ashx|\\.cshtml(\\?|$)",
      "w": 0.5
    },
    "html": {
      "re": "__VIEWSTATE|__EVENTVALIDATION",
      "w": 3
    }
  },
  "go": {
    "name": "Go",
    "cats": [
      "programming-languages"
    ],
    "description": "Go 语言服务端运行时",
    "website": "https://go.dev",
    "color": "#00add8",
    "headers": {
      "x-powered-by": [
        {
          "re": "\\b(go|gin|echo|fiber)\\b",
          "w": 2
        }
      ],
      "server": [
        "go-http-server|fasthttp|\\bgin\\b"
      ]
    }
  },
  "rust": {
    "name": "Rust",
    "cats": [
      "programming-languages"
    ],
    "description": "Rust 服务端运行时",
    "website": "https://www.rust-lang.org",
    "color": "#000000",
    "headers": {
      "x-powered-by": [
        {
          "re": "actix|rocket|axum",
          "w": 2
        }
      ],
      "server": [
        "actix-web"
      ]
    }
  },
  "perl": {
    "name": "Perl / CGI",
    "cats": [
      "programming-languages"
    ],
    "description": "Perl 服务端脚本",
    "website": "https://www.perl.org",
    "color": "#39457e",
    "headers": {
      "x-powered-by": [
        "perl|mod_perl"
      ]
    },
    "url": {
      "re": "\\.cgi|\\.pl(\\?|$)",
      "w": 0.5
    }
  },
  "express": {
    "name": "Express",
    "cats": [
      "web-frameworks"
    ],
    "description": "Node.js 极简 Web 框架",
    "website": "https://expressjs.com",
    "color": "#000000",
    "implies": [
      "nodejs"
    ],
    "headers": {
      "x-powered-by": [
        "^express"
      ]
    },
    "cookies": {
      "re": "^connect\\.sid$|^express\\.sid$",
      "w": 2
    }
  },
  "koa": {
    "name": "Koa",
    "cats": [
      "web-frameworks"
    ],
    "description": "Node.js 异步中间件框架",
    "website": "https://koajs.com",
    "color": "#33333d",
    "implies": [
      "nodejs"
    ],
    "headers": {
      "x-powered-by": [
        "^koa"
      ]
    }
  },
  "nestjs": {
    "name": "NestJS",
    "cats": [
      "web-frameworks"
    ],
    "description": "Node.js 企业级 IoC 框架",
    "website": "https://nestjs.com",
    "color": "#e0234e",
    "implies": [
      "nodejs"
    ],
    "headers": {
      "x-powered-by": [
        "nestjs"
      ]
    }
  },
  "fastify": {
    "name": "Fastify",
    "cats": [
      "web-frameworks"
    ],
    "description": "高性能 Node.js Web 框架",
    "website": "https://fastify.dev",
    "color": "#000000",
    "implies": [
      "nodejs"
    ],
    "headers": {
      "x-powered-by": [
        "fastify"
      ]
    }
  },
  "spring": {
    "name": "Spring / Spring Boot",
    "cats": [
      "web-frameworks"
    ],
    "description": "Java 企业级应用框架",
    "website": "https://spring.io",
    "color": "#6db33f",
    "implies": [
      "java"
    ],
    "headers": {
      "x-powered-by": [
        "spring"
      ],
      "x-application-context": [
        {
          "re": ".+",
          "w": 2
        }
      ]
    },
    "html": {
      "re": "Whitelabel Error Page\\s*</(?:h1|title)>|org\\.springframework\\.|spring-boot(?:[-.][\\d.]+)?\\.(?:js|css)",
      "w": 2
    }
  },
  "django": {
    "name": "Django",
    "cats": [
      "web-frameworks"
    ],
    "description": "Python 全栈 Web 框架",
    "website": "https://www.djangoproject.com",
    "color": "#092e20",
    "implies": [
      "python"
    ],
    "headers": {
      "x-powered-by": [
        "django"
      ]
    },
    "cookies": {
      "re": "^csrftoken$|^sessionid$",
      "w": 1
    },
    "html": {
      "re": "csrfmiddlewaretoken|django\\.contrib|__django_admin",
      "w": 2
    }
  },
  "flask": {
    "name": "Flask",
    "cats": [
      "web-frameworks"
    ],
    "description": "Python 轻量 Web 框架",
    "website": "https://flask.palletsprojects.com",
    "color": "#3babc3",
    "implies": [
      "python"
    ],
    "headers": {
      "server": [
        {
          "re": "werkzeug",
          "w": 2
        }
      ],
      "x-powered-by": [
        "flask"
      ]
    }
  },
  "laravel": {
    "name": "Laravel",
    "cats": [
      "web-frameworks"
    ],
    "description": "PHP 主流 MVC 框架",
    "website": "https://laravel.com",
    "color": "#ff2d20",
    "implies": [
      "php"
    ],
    "cookies": {
      "re": "^laravel_session$|^XSRF-TOKEN$",
      "w": 3
    },
    "html": [
      {
        "re": "@csrf|app\\.js\\?id=",
        "w": 1.5
      }
    ]
  },
  "rails": {
    "name": "Ruby on Rails",
    "cats": [
      "web-frameworks"
    ],
    "description": "Ruby MVC Web 框架",
    "website": "https://rubyonrails.org",
    "color": "#cc0000",
    "implies": [
      "ruby"
    ],
    "headers": {
      "x-powered-by": [
        {
          "re": "rails|passenger",
          "w": 2
        }
      ]
    },
    "cookies": {
      "re": "_session$",
      "w": 0.5
    },
    "html": {
      "re": "name=\"csrf-param\"|name=\"csrf-token\"|rails\\.ujs|assets\\/application-",
      "w": 2
    }
  },
  "wordpress": {
    "name": "WordPress",
    "cats": [
      "cms"
    ],
    "description": "PHP 内容管理系统 (CMS)",
    "website": "https://wordpress.org",
    "color": "#21759b",
    "implies": [
      "php",
      "mysql"
    ],
    "version": "\\1",
    "cookies": {
      "re": "^wordpress_logged_in_|^wp-settings-",
      "w": 3
    },
    "meta": {
      "generator": "wordpress(?: ([\\d.]+))?"
    },
    "scriptSrc": {
      "re": "wp-includes|wp-content",
      "w": 2
    },
    "html": {
      "re": "\\/wp-content\\/|\\/wp-includes\\/|wp-json",
      "w": 3
    }
  },
  "drupal": {
    "name": "Drupal",
    "cats": [
      "cms"
    ],
    "description": "PHP 企业级 CMS",
    "website": "https://www.drupal.org",
    "color": "#0678be",
    "implies": [
      "php"
    ],
    "version": "\\1",
    "headers": {
      "*": [
        {
          "re": "x-drupal-",
          "w": 2
        }
      ]
    },
    "meta": {
      "generator": "drupal(?: ([\\d.]+))?"
    },
    "html": {
      "re": "Drupal\\.settings|sites\\/default\\/files|\\/core\\/misc\\/drupal",
      "w": 3
    }
  },
  "joomla": {
    "name": "Joomla",
    "cats": [
      "cms"
    ],
    "description": "PHP 内容管理系统",
    "website": "https://www.joomla.org",
    "color": "#5091cd",
    "implies": [
      "php"
    ],
    "version": "\\1",
    "meta": {
      "generator": "joomla!?(?: ([\\d.]+))?"
    },
    "html": {
      "re": "\\/components\\/com_|\\/media\\/joomla\\/|option=com_",
      "w": 2
    }
  },
  "shopify": {
    "name": "Shopify",
    "cats": [
      "ecommerce"
    ],
    "description": "SaaS 电商平台",
    "website": "https://www.shopify.com",
    "color": "#7ab55c",
    "excludes": [
      "woocommerce"
    ],
    "headers": {
      "*": [
        {
          "re": "x-shopify-",
          "w": 2
        }
      ]
    },
    "scriptSrc": {
      "re": "cdn\\.shopify\\.com|shopify\\.js",
      "w": 3
    },
    "html": {
      "re": "Shopify\\.theme|shopify-section|\\/cdn\\/shopify\\/",
      "w": 3
    }
  },
  "nextjs": {
    "name": "Next.js",
    "cats": [
      "web-frameworks"
    ],
    "description": "React 全栈 / SSR 框架",
    "website": "https://nextjs.org",
    "color": "#000000",
    "implies": [
      "react",
      "nodejs",
      "webpack"
    ],
    "headers": {
      "*": [
        "x-nextjs-|x-powered-by: next\\.js"
      ]
    },
    "jsNames": {
      "re": "^__NEXT_DATA__$|^__NEXT_ROUTER_BASEPATH$",
      "w": 3
    },
    "scriptSrc": {
      "re": "\\/_next\\/static\\/",
      "w": 3
    },
    "html": {
      "re": "id=\"__NEXT_DATA__\"|\\/_next\\/data\\/",
      "w": 3
    }
  },
  "nuxt": {
    "name": "Nuxt",
    "cats": [
      "web-frameworks"
    ],
    "description": "Vue 全栈 / SSR 框架",
    "website": "https://nuxt.com",
    "color": "#00dc82",
    "implies": [
      "vue",
      "nodejs"
    ],
    "jsNames": {
      "re": "^__NUXT$|^__NUXT_DATA__$|^\\$nuxt$",
      "w": 3
    },
    "scriptSrc": {
      "re": "\\/_nuxt\\/",
      "w": 3
    },
    "html": {
      "re": "__NUXT__|data-server-rendered=\"true\"",
      "w": 2
    }
  },
  "sveltekit": {
    "name": "SvelteKit",
    "cats": [
      "web-frameworks"
    ],
    "description": "Svelte 全栈应用框架",
    "website": "https://svelte.dev/docs/kit",
    "color": "#ff3e00",
    "implies": [
      "svelte",
      "nodejs"
    ],
    "jsNames": {
      "re": "^__sveltekit_",
      "w": 3
    },
    "scriptSrc": {
      "re": "\\/_app\\/immutable\\/",
      "w": 3
    },
    "html": {
      "re": "__sveltekit_",
      "w": 3
    }
  },
  "thinkphp": {
    "name": "ThinkPHP",
    "cats": [
      "web-frameworks"
    ],
    "description": "PHP 国产 MVC 框架",
    "website": "https://www.thinkphp.cn",
    "color": "#1e9fff",
    "implies": [
      "php"
    ],
    "headers": {
      "x-powered-by": [
        "thinkphp"
      ]
    },
    "cookies": {
      "re": "^think_(var|lang|template)$",
      "w": 2
    },
    "html": {
      "re": "ThinkPHP\\s*(?:[Vv]?[\\d.]+|Framework|Exception)|\\/thinkphp\\/|think_var",
      "w": 2
    }
  },
  "symfony": {
    "name": "Symfony",
    "cats": [
      "web-frameworks"
    ],
    "description": "PHP 组件化企业级框架",
    "website": "https://symfony.com",
    "color": "#000000",
    "implies": [
      "php"
    ],
    "headers": {
      "x-debug-token-link": [
        "_profiler"
      ]
    },
    "html": {
      "re": "sf-toolbar|_profiler\\/[a-z0-9]+\\/[a-f0-9]{4,}",
      "w": 2
    }
  },
  "codeigniter": {
    "name": "CodeIgniter",
    "cats": [
      "web-frameworks"
    ],
    "description": "PHP 轻量 MVC 框架",
    "website": "https://codeigniter.com",
    "color": "#ee4323",
    "implies": [
      "php"
    ],
    "cookies": {
      "re": "^ci_session$",
      "w": 3
    }
  },
  "cakephp": {
    "name": "CakePHP",
    "cats": [
      "web-frameworks"
    ],
    "description": "PHP 快速开发框架",
    "website": "https://cakephp.org",
    "color": "#d33c43",
    "implies": [
      "php"
    ],
    "cookies": {
      "re": "^CAKEPHP$",
      "w": 3
    }
  },
  "yii": {
    "name": "Yii",
    "cats": [
      "web-frameworks"
    ],
    "description": "PHP 高性能组件化框架",
    "website": "https://www.yiiframework.com",
    "color": "#0073bb",
    "implies": [
      "php"
    ],
    "cookies": {
      "re": "^YII_CSRF_TOKEN$|^_csrf-[a-z0-9_-]+$",
      "w": 2
    }
  },
  "fastapi": {
    "name": "FastAPI",
    "cats": [
      "web-frameworks"
    ],
    "description": "Python 异步 API 框架",
    "website": "https://fastapi.tiangolo.com",
    "color": "#009688",
    "implies": [
      "python"
    ],
    "headers": {
      "server": [
        {
          "re": "uvicorn",
          "w": 0.5
        }
      ]
    },
    "html": {
      "re": "<title>[^<]*FastAPI[^<]*<\\/title>|FastAPI\\s*-\\s*Swagger UI",
      "w": 3
    }
  },
  "tornado": {
    "name": "Tornado",
    "cats": [
      "web-frameworks"
    ],
    "description": "Python 异步 Web 框架",
    "website": "https://www.tornadoweb.org",
    "color": "#00a86b",
    "implies": [
      "python"
    ],
    "headers": {
      "server": [
        "tornado"
      ]
    },
    "cookies": {
      "re": "^_xsrf$",
      "w": 0.5
    }
  },
  "sanic": {
    "name": "Sanic",
    "cats": [
      "web-frameworks"
    ],
    "description": "Python 高性能异步框架",
    "website": "https://sanic.dev",
    "color": "#ff0d68",
    "implies": [
      "python"
    ],
    "headers": {
      "server": [
        "sanic"
      ]
    }
  },
  "aspnet-core": {
    "name": "ASP.NET Core (Kestrel)",
    "cats": [
      "web-frameworks"
    ],
    "description": "微软跨平台 Web 框架",
    "website": "https://dotnet.microsoft.com/apps/aspnet",
    "color": "#512bd4",
    "implies": [
      "dotnet"
    ],
    "headers": {
      "server": [
        "kestrel"
      ],
      "x-powered-by": [
        {
          "re": "asp\\.net",
          "w": 2
        }
      ]
    },
    "cookies": {
      "re": "\\.AspNetCore\\.",
      "w": 3
    }
  },
  "blazor": {
    "name": "Blazor",
    "cats": [
      "web-frameworks"
    ],
    "description": "基于 .NET 与 WebAssembly 的前端框架",
    "website": "https://dotnet.microsoft.com/apps/aspnet/web-apps/blazor",
    "color": "#512bd4",
    "implies": [
      "dotnet"
    ],
    "scriptSrc": {
      "re": "_framework\\/blazor(\\.webassembly|\\.server)?(\\.min)?\\.js",
      "w": 3
    },
    "html": {
      "re": "_framework\\/blazor|blazor\\.webassembly|blazor-error-ui",
      "w": 3
    }
  },
  "remix": {
    "name": "Remix",
    "cats": [
      "web-frameworks"
    ],
    "description": "React 全栈 Web 框架",
    "website": "https://remix.run",
    "color": "#000000",
    "implies": [
      "react",
      "nodejs"
    ],
    "jsNames": {
      "re": "^__remixContext$",
      "w": 3
    },
    "html": {
      "re": "__remixContext|data-remix|remix-run",
      "w": 3
    }
  },
  "phoenix": {
    "name": "Phoenix",
    "cats": [
      "web-frameworks"
    ],
    "description": "Elixir 实时 Web 框架",
    "website": "https://www.phoenixframework.org",
    "color": "#fd4f00",
    "implies": [
      "elixir"
    ],
    "scriptSrc": {
      "re": "phoenix(_live_view)?(\\.min)?\\.js",
      "w": 2
    },
    "html": {
      "re": "data-phx-[a-z-]+=|phx-click=|phoenix_live_view",
      "w": 2
    }
  },
  "hugo": {
    "name": "Hugo",
    "cats": [
      "ssg"
    ],
    "description": "Go 语言静态站点生成器",
    "website": "https://gohugo.io",
    "color": "#ff4088",
    "version": "\\1",
    "meta": {
      "generator": "hugo(?: ([\\d.]+))?"
    },
    "html": {
      "re": "content=\"Hugo [\\d.]+\"|gohugo\\.io|hugo\\/themes",
      "w": 3
    }
  },
  "hexo": {
    "name": "Hexo",
    "cats": [
      "ssg"
    ],
    "description": "Node.js 静态博客生成器",
    "website": "https://hexo.io",
    "color": "#0e83cd",
    "version": "\\1",
    "meta": {
      "generator": "hexo(?: ([\\d.]+))?"
    },
    "html": {
      "re": "hexo-inject|hexo-blog|\\/npm\\/hexo",
      "w": 2
    }
  },
  "jekyll": {
    "name": "Jekyll",
    "cats": [
      "ssg"
    ],
    "description": "Ruby 静态站点生成器（GitHub Pages 默认）",
    "website": "https://jekyllrb.com",
    "color": "#cc0000",
    "version": "\\1",
    "meta": {
      "generator": "jekyll(?: ([\\d.]+))?"
    },
    "html": {
      "re": "class=\"[^\"]*\\bjekyll\\b|jekyll-theme",
      "w": 2
    }
  },
  "vitepress": {
    "name": "VitePress",
    "cats": [
      "ssg"
    ],
    "description": "基于 Vite 与 Vue 的文档站点生成器",
    "website": "https://vitepress.dev",
    "color": "#5f9ea0",
    "implies": [
      "vue",
      "vite"
    ],
    "scriptSrc": {
      "re": "vitepress|@vitepress\\/",
      "w": 3
    },
    "html": {
      "re": "\\/@vitepress\\/|\\bVPDoc\\b|\\bVPContent\\b|vp-doc|__VP_HASH_MAP__",
      "w": 3
    }
  },
  "vuepress": {
    "name": "VuePress",
    "cats": [
      "ssg"
    ],
    "description": "基于 Vue 的文档站点生成器",
    "website": "https://vuepress.vuejs.org",
    "color": "#3eaf7c",
    "implies": [
      "vue"
    ],
    "scriptSrc": {
      "re": "vuepress|@vuepress\\/",
      "w": 3
    },
    "html": {
      "re": "theme-default-content|vuepress-theme|vp-sidebar",
      "w": 2
    }
  },
  "docusaurus": {
    "name": "Docusaurus",
    "cats": [
      "ssg"
    ],
    "description": "Meta 开源的文档站点生成器",
    "website": "https://docusaurus.io",
    "color": "#25c2a0",
    "implies": [
      "react"
    ],
    "meta": {
      "generator": [
        "docusaurus"
      ]
    },
    "scriptSrc": {
      "re": "docusaurus|@docusaurus\\/",
      "w": 3
    },
    "html": {
      "re": "__docusaurus|docusaurus-theme|class=\"[^\"]*docusaurus",
      "w": 3
    }
  },
  "mkdocs": {
    "name": "MkDocs",
    "cats": [
      "ssg"
    ],
    "description": "Python 文档站点生成器（Material for MkDocs）",
    "website": "https://www.mkdocs.org",
    "color": "#526cfe",
    "implies": [
      "python"
    ],
    "meta": {
      "generator": [
        "^mkdocs\\b"
      ]
    },
    "html": {
      "re": "\\bmd-header\\b|\\bmd-typeset\\b|\\bmd-sidebar\\b",
      "w": 2
    }
  },
  "eleventy": {
    "name": "Eleventy (11ty)",
    "cats": [
      "ssg"
    ],
    "description": "Node.js 静态站点生成器",
    "website": "https://www.11ty.dev",
    "color": "#000000",
    "meta": {
      "generator": [
        "eleventy|11ty"
      ]
    },
    "html": {
      "re": "data-eleventy|\\beleventy-plugin\\b",
      "w": 2
    }
  },
  "pelican": {
    "name": "Pelican",
    "cats": [
      "ssg"
    ],
    "description": "Python 静态博客生成器",
    "website": "https://getpelican.com",
    "color": "#14a0c4",
    "implies": [
      "python"
    ],
    "meta": {
      "generator": [
        "^pelican\\b"
      ]
    },
    "html": {
      "re": "pelican-themes|\\/theme\\/pelican\\/",
      "w": 2
    }
  },
  "gatsby": {
    "name": "Gatsby",
    "cats": [
      "ssg"
    ],
    "description": "React 静态站点生成器",
    "website": "https://www.gatsbyjs.com",
    "color": "#663399",
    "implies": [
      "react",
      "nodejs"
    ],
    "meta": {
      "generator": [
        "^gatsby\\b"
      ]
    },
    "scriptSrc": {
      "re": "gatsby",
      "w": 1
    },
    "html": {
      "re": "___gatsby|page-data\\.json\\/|gatsby-resp-image",
      "w": 3
    }
  },
  "astro": {
    "name": "Astro",
    "cats": [
      "ssg"
    ],
    "description": "内容驱动的静态优先框架（岛屿架构）",
    "website": "https://astro.build",
    "color": "#ff5d01",
    "meta": {
      "generator": [
        "^astro\\b"
      ]
    },
    "html": {
      "re": "astro-island|data-astro-cid|astro-slot|astro-check",
      "w": 3
    }
  },
  "react": {
    "name": "React",
    "cats": [
      "js-frameworks"
    ],
    "description": "Facebook 前端 UI 库",
    "website": "https://react.dev",
    "color": "#61dafb",
    "version": "\\1",
    "js": {
      "React.version": "([\\d.]+)"
    },
    "jsNames": {
      "re": "^React$|^__REACT_DEVTOOLS_GLOBAL_HOOK__$|^_reactRootContainer$",
      "w": 3
    },
    "scriptSrc": [
      "react/([\\d.]+)/",
      "react(?:[-.@]([\\d.]+))?(?:\\.production|\\.development)?(?:\\.min)?\\.js",
      "\\/react\\/",
      "react@([\\d.]+)"
    ],
    "html": {
      "re": "data-reactroot|data-reactid|react-root",
      "w": 2
    }
  },
  "vue": {
    "name": "Vue.js",
    "cats": [
      "js-frameworks"
    ],
    "description": "渐进式前端框架",
    "website": "https://vuejs.org",
    "color": "#4fc08d",
    "version": "\\1",
    "js": {
      "Vue.version": "([\\d.]+)"
    },
    "jsNames": {
      "re": "^Vue$|^__VUE__$|^__VUE_DEVTOOLS_GLOBAL_HOOK__$",
      "w": 3
    },
    "scriptSrc": [
      "vue/([\\d.]+)/",
      "vue(?:[-.@]([\\d.]+))?(?:\\.global|\\.runtime|\\.esm|\\.min)?(?:\\.prod)?\\.js",
      "\\/vue@",
      "vue@([\\d.]+)"
    ],
    "domFlags": {
      "re": "has-data-v-",
      "w": 1
    },
    "html": {
      "re": "data-v-[0-9a-f]{6,8}|v-cloak|\\[v-text\\]",
      "w": 2
    }
  },
  "angular": {
    "name": "Angular",
    "cats": [
      "js-frameworks"
    ],
    "description": "Google 企业级前端框架",
    "website": "https://angular.dev",
    "color": "#dd0031",
    "version": "\\1",
    "jsNames": {
      "re": "^angular$|^ng$",
      "w": 2
    },
    "scriptSrc": {
      "re": "angular(\\.min)?\\.js|@angular\\/",
      "w": 2
    },
    "domFlags": {
      "re": "has-ng-version|has-ng-app",
      "w": 3
    },
    "html": [
      {
        "re": "ng-version=([\\d.]+)",
        "w": 3
      },
      "ng-app=|\\[ng-version\\]"
    ]
  },
  "svelte": {
    "name": "Svelte",
    "cats": [
      "js-frameworks"
    ],
    "description": "编译型前端框架",
    "website": "https://svelte.dev",
    "color": "#ff3e00",
    "scriptSrc": {
      "re": "svelte",
      "w": 1
    },
    "html": {
      "re": "class=\"svelte-|svelte-[a-z0-9]{6}",
      "w": 2
    }
  },
  "jquery": {
    "name": "jQuery",
    "cats": [
      "js-libraries"
    ],
    "description": "经典 JavaScript DOM 库",
    "website": "https://jquery.com",
    "color": "#0769ad",
    "version": "\\1",
    "js": {
      "jQuery.fn.jquery": "^([\\d.]+)$"
    },
    "jsNames": {
      "re": "^jQuery$",
      "w": 3
    },
    "scriptSrc": [
      "jquery/([\\d.]+)/",
      "jquery[-.]([\\d.]+)(?:\\.min|\\.slim)?\\.js",
      "jquery(?:\\.min)?\\.js"
    ],
    "html": {
      "re": "jQuery\\.fn|jQuery\\(document\\)",
      "w": 2
    }
  },
  "bootstrap": {
    "name": "Bootstrap",
    "cats": [
      "ui-frameworks"
    ],
    "description": "UI 组件与响应式框架",
    "website": "https://getbootstrap.com",
    "color": "#7952b3",
    "version": "\\1",
    "js": {
      "bootstrap.Tooltip.VERSION": "^([\\d.]+)$"
    },
    "scriptSrc": [
      "bootstrap/([\\d.]+)/",
      "bootstrap(?:[-.@]([\\d.]+))?(?:\\.bundle)?(?:\\.min)?\\.js",
      "bootstrap@([\\d.]+)"
    ],
    "linkSrc": [
      "bootstrap/([\\d.]+)/",
      "bootstrap(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css",
      "bootstrap@([\\d.]+)"
    ],
    "html": [
      {
        "re": "class=[\"'][^\"']*\\b(btn-primary|navbar-expand)",
        "w": 1.2
      },
      {
        "re": "class=[\"'][^\"']*\\bcontainer-fluid",
        "w": 0.5
      }
    ]
  },
  "tailwind": {
    "name": "Tailwind CSS",
    "cats": [
      "ui-frameworks"
    ],
    "description": "原子化 CSS 框架",
    "website": "https://tailwindcss.com",
    "color": "#06b6d4",
    "linkSrc": "tailwindcss",
    "html": [
      {
        "re": "--tw-",
        "w": 1.2
      }
    ]
  },
  "ant-design": {
    "name": "Ant Design",
    "cats": [
      "ui-frameworks"
    ],
    "description": "企业级 React UI 组件库",
    "website": "https://ant.design",
    "color": "#0170fe",
    "scriptSrc": {
      "re": "antd|ant-design",
      "w": 2
    },
    "html": {
      "re": "class=[\"'][^\"']*\\bant-(?:btn|card|table|layout|form|modal|select)\\b",
      "w": 2
    }
  },
  "element-ui": {
    "name": "Element / Element Plus",
    "cats": [
      "ui-frameworks"
    ],
    "description": "Vue 生态 UI 组件库",
    "website": "https://element.eleme.io",
    "color": "#409eff",
    "implies": [
      "vue"
    ],
    "scriptSrc": {
      "re": "element-ui|element-plus",
      "w": 2
    },
    "html": {
      "re": "class=[\"'][^\"']*\\bel-(?:button|table|form|input|menu)\\b|element-(?:ui|plus)(?:[-.@][\\d.]+)?(?:\\.min)?\\.(?:js|css)",
      "w": 2
    }
  },
  "echarts": {
    "name": "ECharts",
    "cats": [
      "js-libraries"
    ],
    "description": "数据可视化图表库",
    "website": "https://echarts.apache.org",
    "color": "#aa344d",
    "version": "\\1",
    "js": {
      "echarts.version": "^([\\d.]+)$"
    },
    "jsNames": {
      "re": "^echarts$",
      "w": 3
    },
    "scriptSrc": [
      "echarts/([\\d.]+)/",
      "echarts(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "echarts@([\\d.]+)"
    ]
  },
  "threejs": {
    "name": "Three.js",
    "cats": [
      "js-libraries"
    ],
    "description": "WebGL 3D 渲染库",
    "website": "https://threejs.org",
    "color": "#000000",
    "version": "\\1",
    "js": {
      "THREE.REVISION": "^(\\d+)$"
    },
    "jsNames": {
      "re": "^THREE$",
      "w": 3
    },
    "scriptSrc": [
      "three(?:[-.@]([\\d.]+))?(?:\\.min|\\.module)?\\.js",
      "three@([\\d.]+)"
    ]
  },
  "alpinejs": {
    "name": "Alpine.js",
    "cats": [
      "js-frameworks"
    ],
    "description": "轻量级声明式交互库",
    "website": "https://alpinejs.dev",
    "color": "#8bc0d0",
    "scriptSrc": {
      "re": "alpine(\\.min|\\.defer)?\\.js|@alpinejs\\/",
      "w": 3
    },
    "html": {
      "re": "\\bx-data=|\\bx-on:click=|\\bx-cloak\\b|\\bx-init=",
      "w": 2
    }
  },
  "htmx": {
    "name": "htmx",
    "cats": [
      "js-libraries"
    ],
    "description": "以 HTML 属性驱动的局部更新库",
    "website": "https://htmx.org",
    "color": "#3366cc",
    "scriptSrc": {
      "re": "htmx(\\.min|\\.esm)?\\.js|unpkg\\.com\\/htmx|cdn\\.jsdelivr\\.net\\/npm\\/htmx",
      "w": 3
    },
    "html": {
      "re": "\\bhx-(get|post|put|delete|swap|target|trigger)=",
      "w": 2
    }
  },
  "preact": {
    "name": "Preact",
    "cats": [
      "js-frameworks"
    ],
    "description": "轻量级 React 兼容 UI 库",
    "website": "https://preactjs.com",
    "color": "#673ab8",
    "version": "\\1",
    "jsNames": {
      "re": "^preact$|^__PREACT_DEVTOOLS__$",
      "w": 3
    },
    "scriptSrc": [
      "preact(?:[-.@]([\\d.]+))?(?:\\.min|\\.module|\\.umd)?\\.js",
      "preact@",
      "preact@([\\d.]+)"
    ]
  },
  "solid": {
    "name": "SolidJS",
    "cats": [
      "js-frameworks"
    ],
    "description": "细粒度响应式前端框架",
    "website": "https://www.solidjs.com",
    "color": "#2c4f7c",
    "scriptSrc": {
      "re": "solid-js|solid(\\.min)?\\.js",
      "w": 2
    },
    "html": {
      "re": "data-solid-|solid-js",
      "w": 2
    }
  },
  "ember": {
    "name": "Ember.js",
    "cats": [
      "js-frameworks"
    ],
    "description": "约定优于配置的前端框架",
    "website": "https://emberjs.com",
    "color": "#e04e39",
    "scriptSrc": {
      "re": "ember(\\.min)?\\.js|ember-source",
      "w": 2
    },
    "html": {
      "re": "ember-view|data-ember-action|ember-application",
      "w": 2
    }
  },
  "backbone": {
    "name": "Backbone.js",
    "cats": [
      "js-frameworks"
    ],
    "description": "经典 MVC 前端库",
    "website": "https://backbonejs.org",
    "color": "#0074d9",
    "version": "\\1",
    "js": {
      "Backbone.VERSION": "^([\\d.]+)$"
    },
    "jsNames": {
      "re": "^Backbone$",
      "w": 3
    },
    "scriptSrc": [
      "backbone/([\\d.]+)/",
      "backbone(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "backbone@([\\d.]+)"
    ]
  },
  "lit": {
    "name": "Lit",
    "cats": [
      "js-frameworks"
    ],
    "description": "Web Components 开发库",
    "website": "https://lit.dev",
    "color": "#324fff",
    "scriptSrc": {
      "re": "lit-element|lit-html|@lit\\/",
      "w": 2
    }
  },
  "webpack": {
    "name": "Webpack",
    "cats": [
      "build-tools"
    ],
    "description": "前端模块打包器",
    "website": "https://webpack.js.org",
    "color": "#8dd6f9",
    "scriptSrc": {
      "re": "webpack-runtime|webpack\\.runtime",
      "w": 2
    },
    "html": {
      "re": "webpackChunk|webpackJsonp|__webpack_require__",
      "w": 2
    }
  },
  "vite": {
    "name": "Vite",
    "cats": [
      "build-tools"
    ],
    "description": "现代前端构建工具与开发服务器",
    "website": "https://vite.dev",
    "color": "#646cff",
    "scriptSrc": {
      "re": "\\/@vite\\/client|vite\\/dist\\/client",
      "w": 3
    },
    "html": {
      "re": "\\/@vite\\/client|data-vite-dev-id",
      "w": 3
    }
  },
  "create-react-app": {
    "name": "Create React App",
    "cats": [
      "build-tools"
    ],
    "description": "React 官方脚手架（react-scripts）",
    "website": "https://create-react-app.dev",
    "color": "#09d3ac",
    "implies": [
      "react",
      "webpack"
    ],
    "scriptSrc": {
      "re": "\\/static\\/js\\/(main|runtime|vendors?|2)\\.[0-9a-f]{8}\\.(chunk\\.)?js",
      "w": 2
    }
  },
  "mysql": {
    "name": "MySQL / MariaDB",
    "cats": [
      "databases"
    ],
    "description": "关系型数据库（含 MariaDB）",
    "website": "https://www.mysql.com",
    "color": "#4479a1",
    "url": "phpmyadmin|\\/pma\\/|adminer\\.php",
    "html": [
      {
        "re": "SQLSTATE\\[HY000\\] \\[1045\\]|You have an error in your SQL syntax|MySQL server version|mysqli?_connect\\(",
        "w": 2
      }
    ]
  },
  "postgresql": {
    "name": "PostgreSQL",
    "cats": [
      "databases"
    ],
    "description": "关系型数据库",
    "website": "https://www.postgresql.org",
    "color": "#4169e1",
    "headers": {
      "server": [
        "postgrest"
      ]
    },
    "html": {
      "re": "pg_stat_activity|SQLSTATE\\[08006\\]|PG::[A-Za-z]+:|postgres(ql)?:\\/\\/",
      "w": 2
    }
  },
  "mongodb": {
    "name": "MongoDB",
    "cats": [
      "databases"
    ],
    "description": "文档型 NoSQL 数据库",
    "website": "https://www.mongodb.com",
    "color": "#47a248",
    "scriptSrc": {
      "re": "mongodb|mongoose",
      "w": 0.5
    },
    "html": [
      {
        "re": "MongoServerError|MongoError|Cast to ObjectId failed",
        "w": 2
      },
      {
        "re": "ObjectId\\([\"'][0-9a-f]{24}[\"']\\)",
        "w": 2
      }
    ]
  },
  "redis": {
    "name": "Redis",
    "cats": [
      "databases"
    ],
    "description": "内存键值缓存 / 数据存储",
    "website": "https://redis.io",
    "color": "#dc382d",
    "headers": {
      "*": [
        {
          "re": "x-redis",
          "w": 0.5
        }
      ]
    },
    "html": {
      "re": "WRONGTYPE Operation against|redis://////",
      "w": 2
    }
  },
  "elasticsearch": {
    "name": "Elasticsearch",
    "cats": [
      "databases"
    ],
    "description": "分布式搜索与分析引擎",
    "website": "https://www.elastic.co",
    "color": "#005571",
    "headers": {
      "x-elastic-product": [
        "elasticsearch"
      ]
    },
    "html": {
      "re": "\"cluster_name\"\\s*:|You Know, for Search",
      "w": 2
    }
  },
  "mssql": {
    "name": "Microsoft SQL Server",
    "cats": [
      "databases"
    ],
    "description": "微软关系型数据库",
    "website": "https://www.microsoft.com/sql-server",
    "color": "#cc2927",
    "url": {
      "re": "\\.mdf(\\?|$)",
      "w": 1
    },
    "html": {
      "re": "System\\.Data\\.SqlClient|SqlException|SQLSTATE\\[28000\\]|Microsoft SQL Server\\s*(?:Error|JDBC|Native Client)",
      "w": 2
    }
  },
  "oracle": {
    "name": "Oracle Database",
    "cats": [
      "databases"
    ],
    "description": "甲骨文关系型数据库",
    "website": "https://www.oracle.com/database/",
    "color": "#f80000",
    "cookies": {
      "re": "^ORA_WWV_|^ora_",
      "w": 0.5
    },
    "html": {
      "re": "ORA-\\d{5}|oracle\\.jdbc|ojdbc|oracle\\.apex",
      "w": 2
    }
  },
  "sqlite": {
    "name": "SQLite",
    "cats": [
      "databases"
    ],
    "description": "嵌入式文件数据库",
    "website": "https://www.sqlite.org",
    "color": "#003b57",
    "url": {
      "re": "\\.(sqlite3?|db)(\\?|$)",
      "w": 0.5
    },
    "html": {
      "re": "SQLite format 3|sqlite_master|no such table:|SQLite3?::?Exception",
      "w": 2
    }
  },
  "supabase": {
    "name": "Supabase",
    "cats": [
      "databases"
    ],
    "description": "基于 PostgreSQL 的 BaaS 数据服务",
    "website": "https://supabase.com",
    "color": "#3fcf8e",
    "implies": [
      "postgresql"
    ],
    "cookies": {
      "re": "^sb-[a-z0-9]+-auth-token",
      "w": 3
    },
    "scriptSrc": {
      "re": "supabase\\.co|supabase-js|@supabase\\/",
      "w": 3
    },
    "html": {
      "re": "supabase\\.co|__SUPABASE|supabaseKey",
      "w": 2
    }
  },
  "firebase": {
    "name": "Firebase / Firestore",
    "cats": [
      "databases"
    ],
    "description": "Google 实时数据库与后端服务",
    "website": "https://firebase.google.com",
    "color": "#ffca28",
    "js": {
      "firebase": ""
    },
    "jsNames": {
      "re": "^firebase$",
      "w": 2
    },
    "scriptSrc": {
      "re": "gstatic\\.com\\/firebasejs|firebaseio\\.com|firestore\\.googleapis\\.com|firebase(?:-app)?(\\.min)?\\.js",
      "w": 3
    },
    "html": {
      "re": "firebaseio\\.com|firebaseapp\\.com|__FIREBASE|firestore\\.googleapis\\.com",
      "w": 2
    }
  },
  "gtm": {
    "name": "Google Tag Manager",
    "cats": [
      "tag-managers"
    ],
    "description": "谷歌标签管理器",
    "website": "https://tagmanager.google.com",
    "color": "#246fdb",
    "jsNames": {
      "re": "^dataLayer$",
      "w": 1
    },
    "scriptSrc": {
      "re": "googletagmanager\\.com\\/gtm\\.js|gtm\\.js\\?id=GTM-",
      "w": 3
    },
    "html": {
      "re": "\\bGTM-[A-Z0-9]{4,}\\b|googletagmanager\\.com\\/gtm\\.js",
      "w": 3
    }
  },
  "google-analytics": {
    "name": "Google Analytics",
    "cats": [
      "analytics"
    ],
    "description": "谷歌分析与全局站点代码",
    "website": "https://analytics.google.com",
    "color": "#e37400",
    "jsNames": {
      "re": "^gtag$",
      "w": 2
    },
    "scriptSrc": {
      "re": "googletagmanager\\.com\\/gtag\\/js|google-analytics\\.com\\/(analytics|ga)\\.js",
      "w": 3
    },
    "html": {
      "re": "\\bG-[A-Z0-9]{8,}\\b|\\bUA-\\d{4,}-\\d+\\b|gtag\\(\\s*['\"]config['\"]",
      "w": 2
    }
  },
  "baidu-tongji": {
    "name": "百度统计",
    "cats": [
      "analytics"
    ],
    "description": "百度统计流量分析",
    "website": "https://tongji.baidu.com",
    "color": "#2932e1",
    "scriptSrc": {
      "re": "hm\\.baidu\\.com\\/hm\\.js",
      "w": 3
    },
    "html": {
      "re": "hm\\.baidu\\.com\\/hm\\.js|\\b_hmt\\b",
      "w": 2
    }
  },
  "cnzz": {
    "name": "友盟 CNZZ 统计",
    "cats": [
      "analytics"
    ],
    "description": "友盟（CNZZ）站点统计",
    "website": "https://www.umeng.com",
    "color": "#e65c2e",
    "scriptSrc": {
      "re": "(s\\d+|v1)\\.cnzz\\.com|cnzz\\.com\\/(core|c|stat)\\.js",
      "w": 3
    },
    "html": {
      "re": "cnzz\\.com|\\b_czc\\b",
      "w": 2
    }
  },
  "51la": {
    "name": "51.LA 统计",
    "cats": [
      "analytics"
    ],
    "description": "51 啦流量统计",
    "website": "https://www.51.la",
    "color": "#1e88e5",
    "scriptSrc": {
      "re": "(js\\.users|s)\\.51\\.la|51\\.la\\/js",
      "w": 3
    },
    "html": {
      "re": "51\\.la\\/(js|stat)|_LA\\.",
      "w": 2
    }
  },
  "tencent-analytics": {
    "name": "腾讯分析",
    "cats": [
      "analytics"
    ],
    "description": "腾讯移动分析 / 腾讯统计",
    "website": "https://mta.qq.com",
    "color": "#0052d9",
    "scriptSrc": {
      "re": "tajs\\.qq\\.com|ta\\.qq\\.com\\/[^\"']*\\.js",
      "w": 3
    },
    "html": {
      "re": "tajs\\.qq\\.com",
      "w": 2
    }
  },
  "matomo": {
    "name": "Matomo",
    "cats": [
      "analytics"
    ],
    "description": "开源网站流量分析（原 Piwik）",
    "website": "https://matomo.org",
    "color": "#3152a0",
    "scriptSrc": {
      "re": "matomo(\\.js|\\.min\\.js|\\/piwik\\.js|\\/matomo\\.js)|piwik(\\.min)?\\.js",
      "w": 3
    },
    "html": {
      "re": "_paq\\.push|matomo\\.js|piwik\\.js",
      "w": 2
    }
  },
  "adobe-launch": {
    "name": "Adobe Launch / DTM",
    "cats": [
      "tag-managers"
    ],
    "description": "Adobe 体验平台标签管理",
    "website": "https://business.adobe.com/products/experience-platform/launch.html",
    "color": "#eb1000",
    "scriptSrc": {
      "re": "assets\\.adobedtm\\.com|adobedtm\\.com",
      "w": 3
    },
    "html": {
      "re": "_satellite\\b|adobedtm\\.com",
      "w": 2
    }
  },
  "tealium": {
    "name": "Tealium",
    "cats": [
      "tag-managers"
    ],
    "description": "Tealium 标签管理与客户数据平台",
    "website": "https://tealium.com",
    "color": "#00a3e0",
    "scriptSrc": {
      "re": "tags\\.tiqcdn\\.com|tealium",
      "w": 3
    },
    "html": {
      "re": "tags\\.tiqcdn\\.com|\\butag_data\\b",
      "w": 2
    }
  },
  "segment": {
    "name": "Segment",
    "cats": [
      "tag-managers"
    ],
    "description": "Twilio Segment 客户数据平台",
    "website": "https://segment.com",
    "color": "#52bd94",
    "scriptSrc": {
      "re": "cdn\\.segment\\.(com|io)|analytics\\.segment",
      "w": 3
    },
    "html": {
      "re": "cdn\\.segment\\.(com|io)|\\bsegment\\.io\\b",
      "w": 2
    }
  },
  "hotjar": {
    "name": "Hotjar",
    "cats": [
      "analytics"
    ],
    "description": "行为热图与用户反馈分析",
    "website": "https://www.hotjar.com",
    "color": "#ff3c00",
    "scriptSrc": {
      "re": "static\\.hotjar\\.com|hotjar\\.com\\/c\\/hotjar-",
      "w": 3
    },
    "html": {
      "re": "static\\.hotjar\\.com|\\bhjid\\b|\\bhj\\(",
      "w": 2
    }
  },
  "clarity": {
    "name": "Microsoft Clarity",
    "cats": [
      "analytics"
    ],
    "description": "微软行为分析与会话录制",
    "website": "https://clarity.microsoft.com",
    "color": "#0078d4",
    "scriptSrc": {
      "re": "clarity\\.ms\\/(tag|sdk)",
      "w": 3
    },
    "html": {
      "re": "clarity\\.ms|clarity\\(\\s*[\"']",
      "w": 2
    }
  },
  "facebook-pixel": {
    "name": "Meta Pixel",
    "cats": [
      "advertising"
    ],
    "description": "Facebook / Meta 广告转化像素",
    "website": "https://www.facebook.com/business/tools/meta-pixel",
    "color": "#0866ff",
    "scriptSrc": {
      "re": "connect\\.facebook\\.net\\/[^\"']*fbevents\\.js|fbevents\\.js",
      "w": 3
    },
    "html": {
      "re": "fbq\\(\\s*['\"]init['\"]|fbevents\\.js",
      "w": 2
    }
  },
  "tiktok-pixel": {
    "name": "TikTok Pixel",
    "cats": [
      "advertising"
    ],
    "description": "TikTok 广告转化像素",
    "website": "https://ads.tiktok.com",
    "color": "#000000",
    "scriptSrc": {
      "re": "analytics\\.tiktok\\.com|tiktok\\.com\\/i18n\\/pixel",
      "w": 3
    },
    "html": {
      "re": "ttq\\.load|analytics\\.tiktok\\.com",
      "w": 2
    }
  },
  "linkedin-insight": {
    "name": "LinkedIn Insight Tag",
    "cats": [
      "advertising"
    ],
    "description": "领英广告转化追踪",
    "website": "https://business.linkedin.com/marketing-solutions/insight-tag",
    "color": "#0a66c2",
    "scriptSrc": {
      "re": "snap\\.licdn\\.com|licdn\\.com\\/li\\.lms-analytics",
      "w": 3
    },
    "html": {
      "re": "snap\\.licdn\\.com|_linkedin_partner_id",
      "w": 2
    }
  },
  "sensorsdata": {
    "name": "神策数据 Sensors Data",
    "cats": [
      "analytics"
    ],
    "description": "神策用户行为分析 SDK",
    "website": "https://www.sensorsdata.cn",
    "color": "#f5a623",
    "scriptSrc": {
      "re": "sensorsdata|sensors\\.data",
      "w": 2
    },
    "html": {
      "re": "sensorsDataAnalytic|sensorsdata\\.js|sa\\.track\\(",
      "w": 2
    }
  },
  "growingio": {
    "name": "GrowingIO",
    "cats": [
      "analytics"
    ],
    "description": "GrowingIO 增长分析",
    "website": "https://www.growingio.com",
    "color": "#00b5ad",
    "scriptSrc": {
      "re": "assets\\.growingio\\.com|growingio\\.com\\/gio",
      "w": 3
    },
    "html": {
      "re": "assets\\.growingio\\.com|\\bgio\\(",
      "w": 2
    }
  },
  "plausible": {
    "name": "Plausible Analytics",
    "cats": [
      "analytics"
    ],
    "description": "轻量隐私友好型流量分析",
    "website": "https://plausible.io",
    "color": "#5850ec",
    "scriptSrc": {
      "re": "plausible\\.io\\/js|plausible\\.js",
      "w": 3
    },
    "html": {
      "re": "plausible\\.io\\/js|data-domain=\"[^\"]*\"[^>]*plausible",
      "w": 2
    }
  },
  "umami": {
    "name": "Umami",
    "cats": [
      "analytics"
    ],
    "description": "自托管开源流量分析",
    "website": "https://umami.is",
    "color": "#000000",
    "scriptSrc": {
      "re": "\\/umami\\.js|\\/umami\\/|\\/script\\.js\\?website",
      "w": 0.5
    },
    "html": {
      "re": "data-website-id=|umami\\.is",
      "w": 2
    }
  },
  "stripe": {
    "name": "Stripe",
    "cats": [
      "payment-processors"
    ],
    "description": "在线支付与订阅处理",
    "website": "https://stripe.com",
    "color": "#635bff",
    "jsNames": {
      "re": "^Stripe$",
      "w": 3
    },
    "scriptSrc": {
      "re": "js\\.stripe\\.com\\/(v\\d|stripe\\.js)|@stripe\\/(stripe-js|react-stripe-js)",
      "w": 3
    },
    "html": {
      "re": "\\bpk_(live|test)_[0-9A-Za-z]{10,}|\\bStripe\\(|__stripeJs",
      "w": 2
    }
  },
  "paypal": {
    "name": "PayPal",
    "cats": [
      "payment-processors"
    ],
    "description": "PayPal 在线支付",
    "website": "https://www.paypal.com",
    "color": "#003087",
    "jsNames": {
      "re": "^paypal$",
      "w": 2
    },
    "scriptSrc": {
      "re": "paypal\\.com\\/sdk\\/js|paypalobjects\\.com\\/.*(checkout|web|js)|paypal\\.com\\/api\\/checkout",
      "w": 3
    },
    "html": {
      "re": "paypal-button|paypal\\.com\\/sdk\\/js|data-namespace=\"paypal|paypalobjects\\.com",
      "w": 2
    }
  },
  "alipay": {
    "name": "支付宝 Alipay",
    "cats": [
      "payment-processors"
    ],
    "description": "支付宝网页 / 手机支付",
    "website": "https://open.alipay.com",
    "color": "#1677ff",
    "scriptSrc": {
      "re": "(g|wapp)\\.alipay\\.com|alipayobjects\\.com|\\/alipay\\/",
      "w": 2
    },
    "html": {
      "re": "AlipayJSBridge|ap\\.chooseAlipayContact|alipay\\.trade",
      "w": 2
    }
  },
  "wechat-pay": {
    "name": "微信支付",
    "cats": [
      "payment-processors"
    ],
    "description": "微信内 H5 / JSAPI 支付",
    "website": "https://pay.weixin.qq.com",
    "color": "#07c160",
    "scriptSrc": {
      "re": "wx\\.qq\\.com\\/.*jweixin|res\\.wx\\.qq\\.com\\/wxres",
      "w": 1
    },
    "html": {
      "re": "wx\\.chooseWXPay|weixin:\\/\\/wap\\/pay|wxpay\\.qq\\.com",
      "w": 2
    }
  },
  "apple-pay": {
    "name": "Apple Pay",
    "cats": [
      "payment-processors"
    ],
    "description": "Apple 设备钱包支付",
    "website": "https://www.apple.com/apple-pay/",
    "color": "#000000",
    "html": {
      "re": "ApplePaySession|apple-pay-button",
      "w": 2
    }
  },
  "google-pay": {
    "name": "Google Pay",
    "cats": [
      "payment-processors"
    ],
    "description": "Google 钱包支付",
    "website": "https://pay.google.com",
    "color": "#4285f4",
    "scriptSrc": {
      "re": "pay\\.google\\.com\\/(gp\\/p\\/js|pay)",
      "w": 3
    },
    "html": {
      "re": "google\\.payments\\.api\\.PaymentsClient|google-pay-button|googlepay",
      "w": 2
    }
  },
  "adyen": {
    "name": "Adyen",
    "cats": [
      "payment-processors"
    ],
    "description": "Adyen 全球收单与支付网关",
    "website": "https://www.adyen.com",
    "color": "#0abf53",
    "scriptSrc": {
      "re": "checkoutshopper-(live|test)\\.adyen\\.com|adyen\\.com\\/sdk",
      "w": 3
    },
    "html": {
      "re": "AdyenCheckout|checkoutshopper-|adyen\\.com\\/sdk",
      "w": 2
    }
  },
  "braintree": {
    "name": "Braintree",
    "cats": [
      "payment-processors"
    ],
    "description": "PayPal 旗下支付网关",
    "website": "https://www.braintreepayments.com",
    "color": "#000000",
    "scriptSrc": {
      "re": "js\\.braintreegateway\\.com|braintree-web",
      "w": 3
    },
    "html": {
      "re": "braintreegateway\\.com|braintree-web",
      "w": 2
    }
  },
  "square": {
    "name": "Square",
    "cats": [
      "payment-processors"
    ],
    "description": "Square 在线支付",
    "website": "https://squareup.com",
    "color": "#000000",
    "scriptSrc": {
      "re": "js\\.squareup\\.com|squarecdn\\.com|sq-payment",
      "w": 3
    },
    "html": {
      "re": "SqPaymentForm|js\\.squareup\\.com",
      "w": 2
    }
  },
  "klarna": {
    "name": "Klarna",
    "cats": [
      "payment-processors"
    ],
    "description": "先买后付 / 分期支付",
    "website": "https://www.klarna.com",
    "color": "#ffb3c7",
    "scriptSrc": {
      "re": "x\\.klarnacdn\\.net|js\\.klarna\\.com|klarna\\.com\\/.*klarna",
      "w": 3
    },
    "html": {
      "re": "klarnacdn\\.net|klarna-checkout",
      "w": 2
    }
  },
  "unionpay": {
    "name": "银联 UnionPay",
    "cats": [
      "payment-processors"
    ],
    "description": "中国银联在线支付",
    "website": "https://cn.unionpay.com",
    "color": "#e21836",
    "scriptSrc": {
      "re": "gateway\\.95516\\.com|unionpay(secure)?\\.com",
      "w": 3
    },
    "html": [
      {
        "re": "gateway\\.95516\\.com|\\bUpop\\b",
        "w": 1.5
      }
    ]
  },
  "pingpp": {
    "name": "Ping++",
    "cats": [
      "payment-processors"
    ],
    "description": "聚合支付 SDK",
    "website": "https://www.pingxx.com",
    "color": "#00a0e9",
    "scriptSrc": {
      "re": "cdn\\.pingxx\\.com|pingpp(\\.min)?\\.js",
      "w": 3
    },
    "html": {
      "re": "pingpp|pingxx\\.com",
      "w": 2
    }
  },
  "arch-ssr": {
    "name": "SSR 服务端渲染",
    "cats": [
      "architecture"
    ],
    "description": "首屏 HTML 由服务端生成并注水",
    "headers": {
      "*": [
        {
          "re": "x-nextjs-cache|x-nextjs-prerender",
          "w": 2
        }
      ]
    },
    "jsNames": {
      "re": "^__NEXT_DATA__$|^__NUXT$|^__NUXT_DATA__$|^__INITIAL_STATE__$|^__PRELOADED_STATE__$",
      "w": 3
    },
    "html": {
      "re": "id=\"__NEXT_DATA__\"|data-server-rendered=\"true\"|__NUXT__|ng-server-context",
      "w": 3
    }
  },
  "arch-spa": {
    "name": "SPA 单页应用",
    "cats": [
      "architecture"
    ],
    "description": "客户端路由与渲染为主",
    "scriptSrc": {
      "re": "\\/static\\/js\\/main\\.|\\/assets\\/index-|bundle\\.js",
      "w": 0.5
    },
    "domFlags": [
      {
        "re": "empty-spa-root",
        "w": 2
      },
      {
        "re": "root-id:(root|app)",
        "w": 0.5
      }
    ]
  },
  "arch-cms": {
    "name": "CMS 内容管理系统架构",
    "cats": [
      "architecture"
    ],
    "description": "后台管理 + 模板化内容发布",
    "meta": {
      "generator": [
        {
          "re": "wordpress|drupal|joomla",
          "w": 2
        }
      ]
    },
    "html": {
      "re": "\\/wp-content\\/|Drupal\\.settings|option=com_|Shopify\\.theme",
      "w": 2
    }
  },
  "arch-graphql": {
    "name": "GraphQL / API 驱动",
    "cats": [
      "architecture"
    ],
    "description": "前后端分离接口架构",
    "jsNames": {
      "re": "^__APOLLO_STATE__$|^__RELAY_GLOBAL_STORE__$",
      "w": 3
    },
    "scriptSrc": {
      "re": "graphql|apollo-client|relay",
      "w": 1
    },
    "html": {
      "re": "\\/graphql\\b",
      "w": 2
    }
  },
  "arch-microfrontend": {
    "name": "微前端架构",
    "cats": [
      "architecture"
    ],
    "description": "多应用独立构建与运行时装载",
    "jsNames": {
      "re": "^qiankun$|^singleSpa$|^microApp$",
      "w": 3
    },
    "scriptSrc": {
      "re": "qiankun|single-spa|micro-app|@micro-zoe|module-federation",
      "w": 2
    },
    "html": [
      {
        "re": "micro-frontend|module-federation",
        "w": 0.5
      }
    ]
  },
  "arch-cdn": {
    "name": "CDN / 反向代理加速",
    "cats": [
      "architecture"
    ],
    "description": "边缘节点缓存与流量调度",
    "headers": {
      "cf-ray": [
        {
          "re": ".+",
          "w": 2
        }
      ],
      "x-cache": [
        {
          "re": "hit|miss",
          "w": 2
        }
      ],
      "age": [
        {
          "re": "^\\d+$",
          "w": 0.5
        }
      ],
      "*": [
        {
          "re": "x-akamai|x-fastly|x-amz-cf-id|server-timing:.*(cache|edge)",
          "w": 2
        }
      ],
      "server": [
        {
          "re": "cloudflare|akamai|fastly|cloudfront|varnish",
          "w": 2
        }
      ]
    }
  },
  "arch-jamstack": {
    "name": "静态托管 / Jamstack",
    "cats": [
      "architecture"
    ],
    "description": "预渲染静态资源 + CDN 分发",
    "headers": {
      "server": [
        {
          "re": "github\\.com|netlify",
          "w": 2
        }
      ],
      "x-nf-request-id": [
        {
          "re": ".+",
          "w": 2
        }
      ]
    },
    "meta": {
      "generator": [
        {
          "re": "hugo|hexo|jekyll|gatsby|vitepress|vuepress|docusaurus|eleventy|astro|mkdocs",
          "w": 2
        }
      ]
    },
    "html": [
      {
        "re": "astro-island|___gatsby|\\/assets\\/index-[A-Za-z0-9_-]{8}\\.js",
        "w": 0.5
      }
    ]
  },
  "lighttpd": {
    "name": "lighttpd",
    "cats": [
      "web-servers"
    ],
    "description": "轻量高性能 Web 服务器",
    "website": "https://www.lighttpd.net",
    "color": "#0099cc",
    "version": "\\1",
    "headers": {
      "server": "lighttpd(?:/([\\d.]+))?"
    }
  },
  "gunicorn": {
    "name": "Gunicorn",
    "cats": [
      "web-servers"
    ],
    "description": "Python WSGI HTTP 服务器",
    "website": "https://gunicorn.org",
    "color": "#499848",
    "implies": [
      "python"
    ],
    "version": "\\1",
    "headers": {
      "server": "gunicorn(?:/([\\d.]+))?"
    }
  },
  "uvicorn": {
    "name": "Uvicorn",
    "cats": [
      "web-servers"
    ],
    "description": "Python ASGI 服务器",
    "website": "https://www.uvicorn.org",
    "color": "#499848",
    "implies": [
      "python"
    ],
    "version": "\\1",
    "headers": {
      "server": "uvicorn(?:/([\\d.]+))?"
    }
  },
  "waitress": {
    "name": "Waitress",
    "cats": [
      "web-servers"
    ],
    "description": "Python WSGI 服务器",
    "website": "https://docs.pylonsproject.org/projects/waitress/",
    "color": "#499848",
    "implies": [
      "python"
    ],
    "version": "\\1",
    "headers": {
      "server": "waitress(?:/([\\d.]+))?"
    }
  },
  "microsoft-httpapi": {
    "name": "Microsoft HTTPAPI",
    "cats": [
      "web-servers"
    ],
    "description": "Windows HTTP 内核驱动（常见于 IIS / ASP.NET）",
    "website": "https://learn.microsoft.com/iis/",
    "color": "#0078d4",
    "version": "\\1",
    "headers": {
      "server": "microsoft-httpapi(?:/([\\d.]+))?"
    }
  },
  "elixir": {
    "name": "Elixir",
    "cats": [
      "programming-languages"
    ],
    "description": "Erlang VM 上的函数式编程语言",
    "website": "https://elixir-lang.org",
    "color": "#4b275f"
  },
  "lua": {
    "name": "Lua",
    "cats": [
      "programming-languages"
    ],
    "description": "轻量嵌入式脚本语言（OpenResty / Redis 常用）",
    "website": "https://www.lua.org",
    "color": "#000080"
  },
  "lodash": {
    "name": "Lodash",
    "cats": [
      "js-libraries"
    ],
    "description": "JavaScript 实用工具库",
    "website": "https://lodash.com",
    "color": "#3492ff",
    "version": "\\1",
    "scriptSrc": [
      "lodash/([\\d.]+)/",
      "lodash(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "lodash@([\\d.]+)"
    ]
  },
  "underscore": {
    "name": "Underscore.js",
    "cats": [
      "js-libraries"
    ],
    "description": "经典 JavaScript 函数式工具库",
    "website": "https://underscorejs.org",
    "color": "#1d4ed8",
    "version": "\\1",
    "scriptSrc": [
      "underscore/([\\d.]+)/",
      "underscore(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "underscore@([\\d.]+)"
    ]
  },
  "moment": {
    "name": "Moment.js",
    "cats": [
      "js-libraries"
    ],
    "description": "JavaScript 日期处理库",
    "website": "https://momentjs.com",
    "color": "#2c2c2c",
    "version": "\\1",
    "js": {
      "moment.version": "^([\\d.]+)$"
    },
    "scriptSrc": [
      "moment/([\\d.]+)/",
      "moment(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "moment@([\\d.]+)",
      "moment\\.js/([\\d.]+)/"
    ]
  },
  "d3": {
    "name": "D3.js",
    "cats": [
      "js-libraries"
    ],
    "description": "数据驱动文档可视化库",
    "website": "https://d3js.org",
    "color": "#f9a03c",
    "version": "\\1",
    "js": {
      "d3.version": "^([\\d.]+)$"
    },
    "scriptSrc": [
      "d3/([\\d.]+)/",
      "d3(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "d3@([\\d.]+)"
    ]
  },
  "chartjs": {
    "name": "Chart.js",
    "cats": [
      "js-libraries"
    ],
    "description": "Canvas 图表绘制库",
    "website": "https://www.chartjs.org",
    "color": "#ff6384",
    "version": "\\1",
    "js": {
      "Chart.version": "^([\\d.]+)$"
    },
    "scriptSrc": [
      "chart(?:\\.js)?/([\\d.]+)/",
      "chart(?:[-.@]([\\d.]+))?(?:\\.umd)?(?:\\.min)?\\.js",
      "chart@([\\d.]+)",
      "chart\\.js/([\\d.]+)/",
      "chart\\.js@([\\d.]+)"
    ]
  },
  "gsap": {
    "name": "GSAP",
    "cats": [
      "js-libraries"
    ],
    "description": "高性能动画库",
    "website": "https://gsap.com",
    "color": "#88ce02",
    "version": "\\1",
    "js": {
      "gsap.version": "^([\\d.]+)$"
    },
    "scriptSrc": [
      "gsap/([\\d.]+)/",
      "gsap(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "gsap@([\\d.]+)"
    ]
  },
  "swiper": {
    "name": "Swiper",
    "cats": [
      "js-libraries"
    ],
    "description": "移动端触摸滑动组件库",
    "website": "https://swiperjs.com",
    "color": "#0080ff",
    "version": "\\1",
    "scriptSrc": [
      "swiper/([\\d.]+)/",
      "swiper(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "swiper@([\\d.]+)"
    ]
  },
  "axios": {
    "name": "Axios",
    "cats": [
      "js-libraries"
    ],
    "description": "基于 Promise 的 HTTP 客户端",
    "website": "https://axios-http.com",
    "color": "#5a29e4",
    "version": "\\1",
    "js": {
      "axios.VERSION": "^([\\d.]+)$"
    },
    "scriptSrc": [
      "axios/([\\d.]+)/",
      "axios(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "axios@([\\d.]+)"
    ]
  },
  "modernizr": {
    "name": "Modernizr",
    "cats": [
      "js-libraries"
    ],
    "description": "浏览器特性检测库",
    "website": "https://modernizr.com",
    "color": "#e91e63",
    "js": {
      "Modernizr._version": "^([\\d.]+)$"
    }
  },
  "popper": {
    "name": "Popper",
    "cats": [
      "js-libraries"
    ],
    "description": "弹层 / 提示定位引擎",
    "website": "https://popper.js.org",
    "color": "#ff6b6b",
    "version": "\\1",
    "js": {
      "Popper": ""
    },
    "scriptSrc": [
      "popper(?:\\.js)?/([\\d.]+)/",
      "popper(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "popper@([\\d.]+)"
    ]
  },
  "material-ui": {
    "name": "Material UI (MUI)",
    "cats": [
      "ui-frameworks"
    ],
    "description": "React Material Design 组件库",
    "website": "https://mui.com",
    "color": "#007fff",
    "implies": [
      "react"
    ],
    "dom": [
      ".MuiButton-root",
      "[class*=\"MuiBox-root\"]"
    ],
    "html": [
      "MuiBox-root|MuiButton-root|MuiTypography-root|MuiPaper-root"
    ]
  },
  "vuetify": {
    "name": "Vuetify",
    "cats": [
      "ui-frameworks"
    ],
    "description": "Vue Material Design 组件框架",
    "website": "https://vuetifyjs.com",
    "color": "#1867c0",
    "implies": [
      "vue"
    ],
    "version": "\\1",
    "scriptSrc": [
      "vuetify(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "vuetify@([\\d.]+)"
    ],
    "html": [
      "data-v-app|v-application"
    ]
  },
  "qwik": {
    "name": "Qwik",
    "cats": [
      "js-frameworks"
    ],
    "description": "可恢复（resumable）前端框架",
    "website": "https://qwik.dev",
    "color": "#18b6f6",
    "scriptSrc": [
      "\\/qwik(?:[-.@]|\\.)"
    ],
    "html": [
      "qwik-container|q:container|data-qwik-render"
    ]
  },
  "font-awesome": {
    "name": "Font Awesome",
    "cats": [
      "font-scripts"
    ],
    "description": "图标字体库",
    "website": "https://fontawesome.com",
    "color": "#528dd7",
    "version": "\\1",
    "linkSrc": [
      "font-?awesome/([\\d.]+)/",
      "font-?awesome(?:/css)?/all(?:\\.min)?\\.css",
      "font-?awesome(?:\\.min)?\\.css"
    ]
  },
  "google-fonts": {
    "name": "Google Font API",
    "cats": [
      "font-scripts"
    ],
    "description": "Google 在线字体服务",
    "website": "https://fonts.google.com",
    "color": "#4285f4",
    "linkSrc": [
      "fonts\\.googleapis\\.com"
    ]
  },
  "iconfont": {
    "name": "iconfont",
    "cats": [
      "font-scripts"
    ],
    "description": "阿里巴巴矢量图标库",
    "website": "https://www.iconfont.cn",
    "color": "#1677ff",
    "linkSrc": [
      "at\\.alicdn\\.com/t/font"
    ],
    "html": [
      "class=\"[^\"]*\\biconfont\\b"
    ]
  },
  "wix": {
    "name": "Wix",
    "cats": [
      "cms"
    ],
    "description": "SaaS 建站平台",
    "website": "https://www.wix.com",
    "color": "#0c6efc",
    "excludes": [
      "wordpress",
      "squarespace",
      "webflow"
    ],
    "meta": {
      "generator": "wix\\.com"
    },
    "scriptSrc": [
      "static\\.wixstatic\\.com|parastorage\\.com"
    ],
    "html": [
      "wix-warmup-data|data-wix-|wix-code-sdk|static\\.wixstatic\\.com"
    ]
  },
  "squarespace": {
    "name": "Squarespace",
    "cats": [
      "cms"
    ],
    "description": "SaaS 建站平台",
    "website": "https://www.squarespace.com",
    "color": "#000000",
    "excludes": [
      "wordpress",
      "wix",
      "webflow"
    ],
    "scriptSrc": [
      "static1\\.squarespace\\.com"
    ],
    "html": [
      "squarespace\\.com|Static\\.SQUARESPACE_CONTEXT"
    ]
  },
  "webflow": {
    "name": "Webflow",
    "cats": [
      "cms"
    ],
    "description": "可视化建站平台",
    "website": "https://webflow.com",
    "color": "#4353ff",
    "excludes": [
      "wordpress",
      "wix",
      "squarespace"
    ],
    "scriptSrc": [
      "assets\\.website-files\\.com|webflow(?:\\.min)?\\.js"
    ],
    "dom": [
      "html[data-wf-site]",
      "html[data-wf-page]"
    ],
    "html": [
      "data-wf-page|data-wf-site"
    ]
  },
  "ghost": {
    "name": "Ghost",
    "cats": [
      "cms"
    ],
    "description": "Node.js 开源内容管理系统 / 博客平台",
    "website": "https://ghost.org",
    "color": "#15171a",
    "implies": [
      "nodejs"
    ],
    "version": "\\1",
    "meta": {
      "generator": "ghost(?: ([\\d.]+))?"
    },
    "scriptSrc": [
      "ghost(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "ghost@([\\d.]+)"
    ],
    "html": [
      "ghost-(?:content|head)|content=\"Ghost"
    ]
  },
  "woocommerce": {
    "name": "WooCommerce",
    "cats": [
      "ecommerce"
    ],
    "description": "WordPress 开源电商插件",
    "website": "https://woocommerce.com",
    "color": "#96588a",
    "implies": [
      "wordpress",
      "php",
      "mysql"
    ],
    "scriptSrc": [
      "woocommerce"
    ],
    "html": [
      "wp-content/plugins/woocommerce|woocommerce-layout|woocommerce-no-js"
    ]
  },
  "magento": {
    "name": "Magento",
    "cats": [
      "ecommerce"
    ],
    "description": "Adobe 开源电商平台",
    "website": "https://business.adobe.com/products/magento/magento-commerce.html",
    "color": "#ee672f",
    "implies": [
      "php"
    ],
    "cookies": [
      "^X-Magento-Vary$"
    ],
    "scriptSrc": [
      "mage/|requirejs/require\\.js"
    ],
    "html": [
      "Magento_|mage/cookies|requirejs-config\\.js|static/version\\d+"
    ]
  },
  "prestashop": {
    "name": "PrestaShop",
    "cats": [
      "ecommerce"
    ],
    "description": "开源电商建站系统",
    "website": "https://www.prestashop-project.org",
    "color": "#df0067",
    "implies": [
      "php"
    ],
    "cookies": [
      "^PrestaShop-"
    ],
    "meta": {
      "generator": "prestashop"
    },
    "html": [
      "var\\s+prestashop\\s*=|prestashop[-.][\\d.]+(?:\\.min)?\\.js"
    ]
  },
  "bigcommerce": {
    "name": "BigCommerce",
    "cats": [
      "ecommerce"
    ],
    "description": "SaaS 电商平台",
    "website": "https://www.bigcommerce.com",
    "color": "#121118",
    "scriptSrc": [
      "cdn\\d*\\.bigcommerce\\.com|bigcommerce\\.com\\/s-"
    ],
    "html": [
      "cdn\\d*\\.bigcommerce\\.com|bigcommerce\\.com\\/s-|data-bigcommerce"
    ]
  },
  "google-ads": {
    "name": "Google Ads",
    "cats": [
      "advertising"
    ],
    "description": "谷歌广告转化跟踪",
    "website": "https://ads.google.com",
    "color": "#4285f4",
    "scriptSrc": [
      "googleads\\.g\\.doubleclick\\.net"
    ],
    "html": [
      "googlesyndication\\.com/pagead/js/adsbygoogle\\.js|AW-\\d{9,}"
    ]
  },
  "adsense": {
    "name": "Google AdSense",
    "cats": [
      "advertising"
    ],
    "description": "谷歌展示广告",
    "website": "https://www.google.com/adsense",
    "color": "#4285f4",
    "scriptSrc": [
      "pagead2\\.googlesyndication\\.com/pagead/js/adsbygoogle\\.js"
    ],
    "html": [
      "ca-pub-\\d{10,}"
    ]
  },
  "yandex-metrica": {
    "name": "Yandex Metrica",
    "cats": [
      "analytics"
    ],
    "description": "Yandex 流量分析",
    "website": "https://metrica.yandex.com",
    "color": "#fc3f1d",
    "scriptSrc": [
      "mc\\.yandex\\.ru/metrika"
    ],
    "html": [
      "ym\\(\\s*\\d+\\s*,\\s*['\"]init['\"]"
    ]
  },
  "aws": {
    "name": "Amazon Web Services (AWS)",
    "cats": [
      "iaas"
    ],
    "description": "亚马逊云科技（S3、EC2、CloudFront、API Gateway 等）",
    "website": "https://aws.amazon.com",
    "color": "#ff9900",
    "headers": {
      "x-amz-request-id": ".+",
      "x-amz-id-2": ".+",
      "x-amz-bucket-region": ".+",
      "x-amz-version-id": ".+",
      "x-amz-apigw-id": ".+",
      "x-amzn-requestid": ".+",
      "x-amzn-trace-id": {
        "re": ".+",
        "w": 2
      },
      "server": {
        "re": "amazons3",
        "w": 3
      },
      "via": {
        "re": "cloudfront",
        "w": 1.5
      }
    },
    "cookies": [
      "^awsalb",
      "^aws-waf-token$"
    ],
    "scriptSrc": [
      {
        "re": "amazonaws\\.com|cloudfront\\.net|awsstatic\\.com",
        "w": 2
      }
    ],
    "linkSrc": [
      {
        "re": "amazonaws\\.com|cloudfront\\.net|awsstatic\\.com",
        "w": 2
      }
    ],
    "url": [
      {
        "re": "amazonaws\\.com|cloudfront\\.net|amplifyapp\\.com|awsapps\\.com",
        "w": 2
      }
    ]
  },
  "gcp": {
    "name": "Google Cloud Platform (GCP)",
    "cats": [
      "iaas"
    ],
    "description": "谷歌云（Cloud Storage、Cloud Run、App Engine、GKE 等）",
    "website": "https://cloud.google.com",
    "color": "#4285f4",
    "headers": {
      "x-goog-generation": ".+",
      "x-goog-metageneration": ".+",
      "x-goog-hash": ".+",
      "x-goog-stored-content-length": ".+",
      "x-guploader-uploadid": ".+",
      "x-cloud-trace-context": ".+",
      "server": {
        "re": "^uploadserver$",
        "w": 2
      },
      "via": {
        "re": "google frontend",
        "w": 2
      }
    },
    "scriptSrc": [
      {
        "re": "storage\\.googleapis\\.com|storage\\.cloud\\.google\\.com|\\.appspot\\.com|\\.firebaseapp\\.com|\\.web\\.app|\\.run\\.app|\\.cloudfunctions\\.net",
        "w": 2
      }
    ],
    "linkSrc": [
      {
        "re": "storage\\.googleapis\\.com|storage\\.cloud\\.google\\.com|\\.appspot\\.com|\\.firebaseapp\\.com|\\.web\\.app|\\.run\\.app|\\.cloudfunctions\\.net",
        "w": 2
      }
    ],
    "url": [
      {
        "re": "storage\\.googleapis\\.com|\\.appspot\\.com|\\.web\\.app|\\.run\\.app|\\.cloudfunctions\\.net",
        "w": 2
      }
    ]
  },
  "alibaba-cloud": {
    "name": "Alibaba Cloud (阿里云)",
    "cats": [
      "iaas"
    ],
    "description": "阿里云（OSS、ECS、CDN、WAF 等）",
    "website": "https://www.aliyun.com",
    "color": "#ff6a00",
    "headers": {
      "x-oss-request-id": ".+",
      "x-oss-server-time": ".+",
      "x-oss-version-id": ".+",
      "eagleeye-traceid": ".+",
      "x-acs-trace-id": ".+",
      "server": {
        "re": "aliyunoss",
        "w": 3
      }
    },
    "cookies": [
      "^aliyungf_tc$",
      "^acw_tc$",
      "^acw_sc__v2$"
    ],
    "scriptSrc": [
      {
        "re": "aliyuncs\\.com|alicdn\\.com|alikunlun\\.com",
        "w": 2
      }
    ],
    "linkSrc": [
      {
        "re": "aliyuncs\\.com|alicdn\\.com|alikunlun\\.com",
        "w": 2
      }
    ],
    "url": [
      {
        "re": "aliyuncs\\.com|alicdn\\.com",
        "w": 2
      }
    ]
  },
  "tencent-cloud": {
    "name": "Tencent Cloud (腾讯云)",
    "cats": [
      "iaas"
    ],
    "description": "腾讯云（COS、CDN、CLB、EdgeOne 等）",
    "website": "https://cloud.tencent.com",
    "color": "#006eff",
    "headers": {
      "x-cos-request-id": ".+",
      "x-cos-trace-id": ".+",
      "x-cos-version-id": ".+",
      "x-nws-log-uuid": ".+",
      "server": {
        "re": "tencent-cos|tencent-cdn|tencentcloud",
        "w": 3
      }
    },
    "scriptSrc": [
      {
        "re": "myqcloud\\.com|tencent-cloud\\.net|qcloud\\.com",
        "w": 2
      }
    ],
    "linkSrc": [
      {
        "re": "myqcloud\\.com|tencent-cloud\\.net|qcloud\\.com",
        "w": 2
      }
    ],
    "url": [
      {
        "re": "myqcloud\\.com|tencent-cloud\\.net|qcloud\\.com",
        "w": 2
      }
    ]
  },
  "huawei-cloud": {
    "name": "Huawei Cloud (华为云)",
    "cats": [
      "iaas"
    ],
    "description": "华为云（OBS、CDN、WAF 等）",
    "website": "https://www.huaweicloud.com",
    "color": "#c7000b",
    "headers": {
      "x-obs-request-id": ".+",
      "x-obs-id-2": ".+",
      "x-obs-version-id": ".+",
      "server": {
        "re": "^obs$",
        "w": 2.5
      }
    },
    "cookies": [
      "^hwwafsesid$",
      "^hwwafsestime$"
    ],
    "scriptSrc": [
      {
        "re": "myhuaweicloud\\.com|huaweicloud\\.com|hicloud\\.com",
        "w": 2
      }
    ],
    "linkSrc": [
      {
        "re": "myhuaweicloud\\.com|huaweicloud\\.com|hicloud\\.com",
        "w": 2
      }
    ],
    "url": [
      {
        "re": "myhuaweicloud\\.com|huaweicloud\\.com",
        "w": 2
      }
    ]
  },
  "digitalocean": {
    "name": "DigitalOcean",
    "cats": [
      "iaas"
    ],
    "description": "DigitalOcean 云主机、Spaces 对象存储与 App Platform",
    "website": "https://www.digitalocean.com",
    "color": "#0080ff",
    "headers": {
      "server": {
        "re": "digitalocean",
        "w": 3
      }
    },
    "scriptSrc": [
      {
        "re": "digitaloceanspaces\\.com|ondigitalocean\\.app|digitalocean\\.com",
        "w": 2
      }
    ],
    "linkSrc": [
      {
        "re": "digitaloceanspaces\\.com|ondigitalocean\\.app|digitalocean\\.com",
        "w": 2
      }
    ],
    "url": [
      {
        "re": "digitaloceanspaces\\.com|ondigitalocean\\.app",
        "w": 2
      }
    ]
  },
  "oracle-cloud": {
    "name": "Oracle Cloud (OCI)",
    "cats": [
      "iaas"
    ],
    "description": "甲骨文云（对象存储、负载均衡、API 网关等）",
    "website": "https://www.oracle.com/cloud/",
    "color": "#f80000",
    "headers": {
      "opc-request-id": ".+",
      "opc-work-request-id": ".+",
      "x-oracle-dms-ecid": ".+"
    },
    "scriptSrc": [
      {
        "re": "oraclecloud\\.com|oci\\.oracle\\.com",
        "w": 2
      }
    ],
    "linkSrc": [
      {
        "re": "oraclecloud\\.com|oci\\.oracle\\.com",
        "w": 2
      }
    ],
    "url": [
      {
        "re": "oraclecloud\\.com",
        "w": 2
      }
    ]
  },
  "ibm-cloud": {
    "name": "IBM Cloud",
    "cats": [
      "iaas"
    ],
    "description": "IBM 云（对象存储 COS、Cloud Foundry、Kubernetes 服务等）",
    "website": "https://www.ibm.com/cloud",
    "color": "#0f62fe",
    "headers": {
      "x-global-transaction-id": {
        "re": ".+",
        "w": 2
      }
    },
    "scriptSrc": [
      {
        "re": "bluemix\\.net|ibmcloud\\.com|cloud-object-storage\\.appdomain\\.cloud",
        "w": 2
      }
    ],
    "linkSrc": [
      {
        "re": "bluemix\\.net|ibmcloud\\.com|cloud-object-storage\\.appdomain\\.cloud",
        "w": 2
      }
    ],
    "url": [
      {
        "re": "bluemix\\.net|ibmcloud\\.com|cloud-object-storage\\.appdomain\\.cloud",
        "w": 2
      }
    ]
  },
  "fingerprintjs": {
    "name": "FingerprintJS",
    "cats": [
      "browser-fingerprinting"
    ],
    "description": "浏览器指纹识别库（FingerprintJS / Fingerprint Pro）",
    "website": "https://fingerprint.com",
    "color": "#f04438",
    "version": "\\1",
    "js": {
      "FingerprintJS.version": "([\\d.]+)",
      "FingerprintJS.VERSION": "([\\d.]+)",
      "Fingerprint2.version": "([\\d.]+)",
      "Fingerprint2.VERSION": "([\\d.]+)"
    },
    "jsNames": {
      "re": "^FingerprintJS$|^Fingerprint2$|^FingerprintJSV3$|^fpjs$",
      "w": 3
    },
    "scriptSrc": [
      "fingerprint(?:js2?|js-pro)?(?:[-.@]([\\d.]+))?(?:\\.umd)?(?:\\.min)?\\.js",
      "fpnpmcdn\\.net/fpjs|cdn\\.fpjs\\.io|fpjs\\.io|fingerprint\\.com"
    ],
    "cookies": [
      "^_fpjs",
      "^fpjs"
    ],
    "html": {
      "re": "fpnpmcdn\\.net|cdn\\.fpjs\\.io|fingerprint(?:js2?|js-pro)?(?:[-.@][\\d.]+)?(?:\\.umd)?(?:\\.min)?\\.js",
      "w": 2
    }
  },
  "clientjs": {
    "name": "ClientJS",
    "cats": [
      "browser-fingerprinting"
    ],
    "description": "纯前端浏览器指纹采集库",
    "website": "https://clientjs.org",
    "color": "#38bdf8",
    "version": "\\1",
    "js": {
      "ClientJS.version": "([\\d.]+)"
    },
    "jsNames": {
      "re": "^ClientJS$",
      "w": 3
    },
    "scriptSrc": [
      "clientjs(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "clientjs@([\\d.]+)"
    ],
    "html": {
      "re": "clientjs\\.org|clientjs\\.min\\.js|new ClientJS",
      "w": 1.8
    }
  },
  "botd": {
    "name": "BotD",
    "cats": [
      "browser-fingerprinting"
    ],
    "description": "FingerprintJS 开源机器人检测与指纹探测 SDK",
    "website": "https://github.com/fingerprintjs/BotD",
    "color": "#111827",
    "jsNames": {
      "re": "^BotD$",
      "w": 3
    },
    "scriptSrc": [
      "botd(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "fpnpmcdn\\.net/botd|cdn\\.fpjs\\.io/botd",
      "botd@([\\d.]+)"
    ],
    "html": {
      "re": "fpnpmcdn\\.net/botd|botd\\.min\\.js",
      "w": 2
    }
  },
  "thumbmarkjs": {
    "name": "ThumbmarkJS",
    "cats": [
      "browser-fingerprinting"
    ],
    "description": "开源浏览器指纹识别库（ThumbmarkJS）",
    "website": "https://github.com/thumbmarkjs/thumbmarkjs",
    "color": "#6366f1",
    "version": "\\1",
    "jsNames": {
      "re": "^ThumbmarkJS$",
      "w": 3
    },
    "scriptSrc": [
      "thumbmark(?:js)?(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "thumbmarkjs"
    ]
  },
  "creepjs": {
    "name": "CreepJS",
    "cats": [
      "browser-fingerprinting"
    ],
    "description": "浏览器指纹暴露面检测工具",
    "website": "https://github.com/abrahamjuliot/creepjs",
    "color": "#a855f7",
    "scriptSrc": [
      "creep\\.js|creepjs"
    ],
    "html": {
      "re": "abrahamjuliot\\/creepjs|creepjs\\.(?:min\\.)?js",
      "w": 1.8
    }
  },
  "maxmind": {
    "name": "MaxMind minFraud",
    "cats": [
      "browser-fingerprinting"
    ],
    "description": "MaxMind 设备指纹与反欺诈评分",
    "website": "https://www.maxmind.com/en/solutions/minfraud-services",
    "color": "#1e40af",
    "jsNames": {
      "re": "^minFraud$",
      "w": 3
    },
    "scriptSrc": [
      "minfraud(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|js\\.maxmind\\.com/js",
      "minfraud@([\\d.]+)"
    ],
    "html": {
      "re": "device\\.maxmind\\.com|minfraud\\.js",
      "w": 2
    }
  },
  "threatmetrix": {
    "name": "ThreatMetrix",
    "cats": [
      "browser-fingerprinting"
    ],
    "description": "LexisNexis ThreatMetrix 设备指纹与风控",
    "website": "https://risk.lexisnexis.com/products/threatmetrix",
    "color": "#dc2626",
    "jsNames": {
      "re": "^_tmx$|^TMX$",
      "w": 2.5
    },
    "scriptSrc": [
      "online-metrix\\.net|threatmetrix\\.com|tmx\\.js|threatmetrix\\.js"
    ],
    "linkSrc": [
      "online-metrix\\.net|threatmetrix\\.com"
    ],
    "html": {
      "re": "online-metrix\\.net|threatmetrix\\.com|threatmetrix\\.js",
      "w": 2
    }
  },
  "seon": {
    "name": "SEON",
    "cats": [
      "browser-fingerprinting"
    ],
    "description": "SEON 设备指纹与反欺诈",
    "website": "https://seon.io",
    "color": "#0ea5e9",
    "jsNames": {
      "re": "^SEON$",
      "w": 3
    },
    "scriptSrc": [
      "seon(?:js)?(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|cdn\\.seon\\.io|seon\\.io/"
    ],
    "html": {
      "re": "cdn\\.seon\\.io|seon\\.io/",
      "w": 1.5
    }
  },
  "sift": {
    "name": "Sift",
    "cats": [
      "browser-fingerprinting"
    ],
    "description": "Sift 设备指纹与欺诈风控",
    "website": "https://sift.com",
    "color": "#4f46e5",
    "jsNames": {
      "re": "^_sift$",
      "w": 2.5
    },
    "scriptSrc": [
      "sift(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|cdn\\.sift\\.com|siftscience\\.com",
      "sift@([\\d.]+)"
    ],
    "html": {
      "re": "siftscience\\.com|cdn\\.sift\\.com",
      "w": 2
    }
  },
  "castle": {
    "name": "Castle",
    "cats": [
      "browser-fingerprinting"
    ],
    "description": "Castle 设备指纹与账号风控",
    "website": "https://castle.io",
    "color": "#7c3aed",
    "jsNames": {
      "re": "^_castle$",
      "w": 2.5
    },
    "scriptSrc": [
      "castle(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|cdn\\.castle\\.io|castle\\.io/",
      "castle@([\\d.]+)"
    ],
    "html": {
      "re": "cdn\\.castle\\.io|castle\\.io/",
      "w": 1.5
    }
  },
  "bulma": {
    "name": "Bulma",
    "cats": [
      "ui-frameworks"
    ],
    "description": "纯 CSS Flexbox 布局框架",
    "website": "https://bulma.io",
    "color": "#00d1b2",
    "version": "\\1",
    "linkSrc": [
      "bulma/([\\d.]+)/",
      "bulma(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css",
      "bulma@([\\d.]+)"
    ],
    "html": [
      {
        "re": "--bulma-",
        "w": 3
      },
      {
        "re": "class=[\"'][^\"']*\\b(?:navbar-burger|is-grouped|is-boxed)\\b",
        "w": 1.2
      }
    ]
  },
  "foundation": {
    "name": "Foundation Sites",
    "cats": [
      "ui-frameworks"
    ],
    "description": "响应式前端框架（Zurb Foundation）",
    "website": "https://get.foundation",
    "color": "#1468a0",
    "version": "\\1",
    "js": {
      "Foundation.version": "([\\d.]+)"
    },
    "jsNames": {
      "re": "^Foundation$",
      "w": 2
    },
    "scriptSrc": [
      "foundation(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "foundation-sites",
      "foundation@([\\d.]+)"
    ],
    "linkSrc": [
      "foundation(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css",
      "foundation-sites",
      "foundation@([\\d.]+)"
    ],
    "html": {
      "re": "class=[\"'][^\"']*\\b(?:small-12|large-6|medium-4)\\s+columns\\b|data-reveal|data-tooltip",
      "w": 1.2
    }
  },
  "semantic-ui": {
    "name": "Semantic UI",
    "cats": [
      "ui-frameworks"
    ],
    "description": "自然语言命名的 UI 组件框架",
    "website": "https://semantic-ui.com",
    "color": "#35bdb2",
    "implies": [
      "jquery"
    ],
    "version": "\\1",
    "scriptSrc": [
      "semantic(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "semantic-ui",
      "semantic@([\\d.]+)"
    ],
    "linkSrc": [
      "semantic(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css",
      "semantic-ui",
      "semantic@([\\d.]+)"
    ],
    "html": [
      {
        "re": "class=[\"'][^\"']*\\bui (?:button|segment|grid|modal|dropdown|message|form|menu)\\b",
        "w": 1.6
      },
      {
        "re": "semantic(?:-ui)?(?:[-.@][\\d.]+)?(?:\\.min)?\\.(?:js|css)|semantic-ui-css",
        "w": 2
      }
    ]
  },
  "materialize": {
    "name": "Materialize",
    "cats": [
      "ui-frameworks"
    ],
    "description": "基于 Material Design 的响应式 CSS 框架",
    "website": "https://materializecss.com",
    "color": "#ee6e73",
    "version": "\\1",
    "scriptSrc": [
      "materialize(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "materialize@([\\d.]+)"
    ],
    "linkSrc": [
      "materialize(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css",
      "materialize@([\\d.]+)"
    ],
    "html": {
      "re": "materializecss\\.com|class=[\"'][^\"']*\\bwaves-effect\\b",
      "w": 1.5
    }
  },
  "uikit": {
    "name": "UIkit",
    "cats": [
      "ui-frameworks"
    ],
    "description": "YOOtheme 轻量模块化前端框架",
    "website": "https://getuikit.com",
    "color": "#2396f3",
    "version": "\\1",
    "js": {
      "UIkit.version": "([\\d.]+)"
    },
    "jsNames": {
      "re": "^UIkit$",
      "w": 3
    },
    "scriptSrc": [
      "uikit(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "uikit@([\\d.]+)"
    ],
    "linkSrc": [
      "uikit(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css",
      "uikit@([\\d.]+)"
    ],
    "html": {
      "re": "class=[\"'][^\"']*\\buk-(?:container|grid|navbar|button|card|nav)\\b",
      "w": 1.5
    }
  },
  "pure-css": {
    "name": "Pure.css",
    "cats": [
      "ui-frameworks"
    ],
    "description": "Yahoo 轻量 CSS 框架",
    "website": "https://purecss.io",
    "color": "#5e6b75",
    "version": "\\1",
    "linkSrc": [
      "pure(?:[-.@]([\\d.]+))?(?:[-.]min)?\\.css|purecss",
      "pure@([\\d.]+)"
    ],
    "html": {
      "re": "class=[\"'][^\"']*\\bpure-(?:g|u|menu|form|button|table)\\b",
      "w": 1.6
    }
  },
  "chakra-ui": {
    "name": "Chakra UI",
    "cats": [
      "ui-frameworks"
    ],
    "description": "React 无障碍组件库",
    "website": "https://v2.chakra-ui.com",
    "color": "#319795",
    "implies": [
      "react"
    ],
    "html": {
      "re": "--chakra-[a-z0-9-]+\\s*:|chakra-ui(?:\\.min)?\\.(?:js|css)",
      "w": 3
    }
  },
  "mantine": {
    "name": "Mantine",
    "cats": [
      "ui-frameworks"
    ],
    "description": "React 组件与 Hooks 库",
    "website": "https://mantine.dev",
    "color": "#339af0",
    "implies": [
      "react"
    ],
    "html": [
      {
        "re": "--mantine-|\\bmantine-[a-z]",
        "w": 2.5
      }
    ]
  },
  "quasar": {
    "name": "Quasar",
    "cats": [
      "ui-frameworks"
    ],
    "description": "Vue 跨平台 UI 框架",
    "website": "https://quasar.dev",
    "color": "#1976d2",
    "implies": [
      "vue"
    ],
    "version": "\\1",
    "scriptSrc": [
      {
        "re": "quasar(?:\\.umd|\\.prod)?(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
        "w": 2.5
      }
    ],
    "linkSrc": [
      {
        "re": "quasar(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css",
        "w": 2.5
      }
    ],
    "html": {
      "re": "id=[\"']q-app[\"']|--q-primary|\\bq-(?:btn|card|toolbar|page|drawer|layout)\\b",
      "w": 2.5
    }
  },
  "arco-design": {
    "name": "Arco Design",
    "cats": [
      "ui-frameworks"
    ],
    "description": "字节跳动企业级 UI 组件库",
    "website": "https://arco.design",
    "color": "#165dff",
    "version": "\\1",
    "scriptSrc": [
      {
        "re": "arco-design|arco(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
        "w": 2
      }
    ],
    "linkSrc": [
      {
        "re": "arco-design|arco(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css",
        "w": 2
      }
    ],
    "html": {
      "re": "\\barco-(?:btn|card|table|layout|menu|modal|form|input|select)\\b",
      "w": 2
    }
  },
  "layui": {
    "name": "Layui",
    "cats": [
      "ui-frameworks"
    ],
    "description": "经典模块化前端 UI 框架",
    "website": "https://layui.dev",
    "color": "#16baaa",
    "version": "\\1",
    "js": {
      "layui.v": "([\\d.]+)"
    },
    "jsNames": {
      "re": "^layui$",
      "w": 3
    },
    "scriptSrc": [
      "layui(?:[-.@]([\\d.]+))?(?:\\.all)?(?:\\.min)?\\.js|layui/",
      "layui@([\\d.]+)"
    ],
    "linkSrc": [
      "layui(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css|layui/",
      "layui@([\\d.]+)"
    ],
    "html": {
      "re": "class=[\"'][^\"']*\\blayui-(?:btn|form|table|nav|card|input|select|layer)\\b",
      "w": 2
    }
  },
  "vant": {
    "name": "Vant",
    "cats": [
      "ui-frameworks"
    ],
    "description": "移动端 Vue 组件库",
    "website": "https://vant-ui.github.io/vant/",
    "color": "#1989fa",
    "implies": [
      "vue"
    ],
    "version": "\\1",
    "jsNames": {
      "re": "^vant$",
      "w": 2
    },
    "scriptSrc": [
      "vant(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "vant@([\\d.]+)"
    ],
    "linkSrc": [
      "vant(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css",
      "vant@([\\d.]+)"
    ],
    "html": {
      "re": "class=[\"'][^\"']*\\bvan-(?:button|cell|navbar|tabbar|field|dialog|popup|toast|icon|list|form)\\b",
      "w": 2
    }
  },
  "weui": {
    "name": "WeUI",
    "cats": [
      "ui-frameworks"
    ],
    "description": "微信官方样式库",
    "website": "https://weui.io",
    "color": "#07c160",
    "version": "\\1",
    "linkSrc": [
      "weui(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css|weui/",
      "weui@([\\d.]+)"
    ],
    "scriptSrc": [
      "weui(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|weui/",
      "weui@([\\d.]+)"
    ],
    "html": {
      "re": "class=[\"'][^\"']*\\bweui-(?:btn|cell|dialog|input|panel|media-box|tabbar)\\b",
      "w": 2
    }
  },
  "iview": {
    "name": "View UI (iView)",
    "cats": [
      "ui-frameworks"
    ],
    "description": "Vue 生态 UI 组件库",
    "website": "https://www.iviewui.com",
    "color": "#2d8cf0",
    "implies": [
      "vue"
    ],
    "version": "\\1",
    "scriptSrc": [
      "iview(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|view-design",
      "iview@([\\d.]+)"
    ],
    "linkSrc": [
      "iview(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css|view-design",
      "iview@([\\d.]+)"
    ],
    "html": {
      "re": "class=[\"'][^\"']*\\bivu-(?:btn|table|card|menu|form|input|modal|select)\\b",
      "w": 2
    }
  },
  "daisyui": {
    "name": "daisyUI",
    "cats": [
      "ui-frameworks"
    ],
    "description": "Tailwind CSS 组件插件",
    "website": "https://daisyui.com",
    "color": "#1ad1a5",
    "implies": [
      "tailwind"
    ],
    "linkSrc": [
      "daisyui|daisyui(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css",
      "daisyui@([\\d.]+)"
    ],
    "html": {
      "re": "--rounded-btn\\s*:|--animation-btn\\s*:|--btn-focus-scale\\s*:",
      "w": 3
    }
  },
  "nextui": {
    "name": "NextUI / HeroUI",
    "cats": [
      "ui-frameworks"
    ],
    "description": "React 现代组件库（NextUI / HeroUI）",
    "website": "https://www.heroui.com",
    "color": "#000000",
    "implies": [
      "react",
      "tailwind"
    ],
    "html": {
      "re": "--nextui-|--heroui-",
      "w": 3
    }
  },
  "primereact": {
    "name": "PrimeReact",
    "cats": [
      "ui-frameworks"
    ],
    "description": "React 企业级 UI 组件库",
    "website": "https://primereact.org",
    "color": "#06b6d4",
    "implies": [
      "react"
    ],
    "version": "\\1",
    "jsNames": {
      "re": "^PrimeReact$",
      "w": 3
    },
    "linkSrc": [
      "primereact(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css|primereact/",
      "primereact@([\\d.]+)"
    ],
    "scriptSrc": [
      "primereact(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|primereact/",
      "primereact@([\\d.]+)"
    ]
  },
  "primevue": {
    "name": "PrimeVue",
    "cats": [
      "ui-frameworks"
    ],
    "description": "Vue 企业级 UI 组件库",
    "website": "https://primevue.org",
    "color": "#41b883",
    "implies": [
      "vue"
    ],
    "version": "\\1",
    "jsNames": {
      "re": "^PrimeVue$",
      "w": 3
    },
    "linkSrc": [
      "primevue(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css|primevue/",
      "primevue@([\\d.]+)"
    ],
    "scriptSrc": [
      "primevue(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|primevue/",
      "primevue@([\\d.]+)"
    ],
    "html": {
      "re": "\\bdata-pc-name=[\"']",
      "w": 2
    }
  },
  "jquery-ui": {
    "name": "jQuery UI",
    "cats": [
      "js-libraries"
    ],
    "description": "jQuery 官方 UI 交互与组件库",
    "website": "https://jqueryui.com",
    "color": "#0f74b5",
    "implies": [
      "jquery"
    ],
    "version": "\\1",
    "js": {
      "jQuery.ui.version": "^([\\d.]+)$"
    },
    "scriptSrc": [
      "jquery-ui(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "jquery-ui/",
      "jquery-ui@([\\d.]+)"
    ],
    "linkSrc": [
      "jquery-ui(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css",
      "jquery-ui/",
      "jquery-ui@([\\d.]+)"
    ],
    "html": {
      "re": "class=[\"'][^\"']*\\bui-(?:dialog|datepicker|slider|autocomplete|accordion|tabs)\\b",
      "w": 1.6
    }
  },
  "redux": {
    "name": "Redux",
    "cats": [
      "js-libraries"
    ],
    "description": "JavaScript 可预测状态管理库",
    "website": "https://redux.js.org",
    "color": "#764abc",
    "version": "\\1",
    "jsNames": {
      "re": "^Redux$",
      "w": 3
    },
    "scriptSrc": [
      "redux(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "redux/([\\d.]+)/",
      "redux@([\\d.]+)"
    ],
    "html": {
      "re": "__REDUX_DEVTOOLS_EXTENSION__|__REDUX_STATE__",
      "w": 2
    }
  },
  "mobx": {
    "name": "MobX",
    "cats": [
      "js-libraries"
    ],
    "description": "响应式状态管理库",
    "website": "https://mobx.js.org",
    "color": "#ff9955",
    "version": "\\1",
    "js": {
      "mobx": ""
    },
    "scriptSrc": [
      "mobx(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "mobx@([\\d.]+)"
    ]
  },
  "rxjs": {
    "name": "RxJS",
    "cats": [
      "js-libraries"
    ],
    "description": "响应式编程与异步数据流库",
    "website": "https://rxjs.dev",
    "color": "#b7178c",
    "version": "\\1",
    "js": {
      "rxjs": ""
    },
    "jsNames": {
      "re": "^rxjs$",
      "w": 3
    },
    "scriptSrc": [
      "rxjs(?:[-.@]([\\d.]+))?(?:\\.umd)?(?:\\.min)?\\.js",
      "rxjs/([\\d.]+)/",
      "rxjs@([\\d.]+)"
    ]
  },
  "dayjs": {
    "name": "Day.js",
    "cats": [
      "js-libraries"
    ],
    "description": "轻量级日期时间库",
    "website": "https://day.js.org",
    "color": "#ff5f4c",
    "version": "\\1",
    "js": {
      "dayjs": ""
    },
    "jsNames": {
      "re": "^dayjs$",
      "w": 3
    },
    "scriptSrc": [
      "dayjs(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "dayjs/([\\d.]+)/",
      "dayjs@([\\d.]+)"
    ]
  },
  "luxon": {
    "name": "Luxon",
    "cats": [
      "js-libraries"
    ],
    "description": "现代日期时间处理库",
    "website": "https://moment.github.io/luxon/",
    "color": "#1e88e5",
    "version": "\\1",
    "js": {
      "luxon": ""
    },
    "jsNames": {
      "re": "^luxon$",
      "w": 3
    },
    "scriptSrc": [
      "luxon(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "luxon/([\\d.]+)/",
      "luxon@([\\d.]+)"
    ]
  },
  "handlebars": {
    "name": "Handlebars",
    "cats": [
      "js-libraries"
    ],
    "description": "Mustache 风格的模板引擎",
    "website": "https://handlebarsjs.com",
    "color": "#f0772b",
    "version": "\\1",
    "js": {
      "Handlebars.VERSION": "^([\\d.]+)$",
      "Handlebars": ""
    },
    "jsNames": {
      "re": "^Handlebars$",
      "w": 3
    },
    "scriptSrc": [
      "handlebars(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "handlebars/([\\d.]+)/",
      "handlebars@([\\d.]+)"
    ]
  },
  "mustache": {
    "name": "Mustache",
    "cats": [
      "js-libraries"
    ],
    "description": "Logic-less 模板引擎",
    "website": "https://mustache.github.io",
    "color": "#e67e22",
    "version": "\\1",
    "js": {
      "Mustache": ""
    },
    "jsNames": {
      "re": "^Mustache$",
      "w": 3
    },
    "scriptSrc": [
      "mustache(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "mustache/([\\d.]+)/",
      "mustache@([\\d.]+)"
    ]
  },
  "clipboardjs": {
    "name": "Clipboard.js",
    "cats": [
      "js-libraries"
    ],
    "description": "现代剪贴板复制库",
    "website": "https://clipboardjs.com",
    "color": "#2563eb",
    "version": "\\1",
    "js": {
      "ClipboardJS": ""
    },
    "jsNames": {
      "re": "^ClipboardJS$",
      "w": 3
    },
    "scriptSrc": [
      "clipboard(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "clipboardjs",
      "clipboard@([\\d.]+)"
    ]
  },
  "select2": {
    "name": "Select2",
    "cats": [
      "js-libraries"
    ],
    "description": "jQuery 下拉选择增强库",
    "website": "https://select2.org",
    "color": "#5897fb",
    "implies": [
      "jquery"
    ],
    "version": "\\1",
    "js": {
      "jQuery.fn.select2": ""
    },
    "scriptSrc": [
      "select2(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "select2/([\\d.]+)/",
      "select2@([\\d.]+)"
    ],
    "linkSrc": [
      "select2(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css",
      "select2/([\\d.]+)/",
      "select2@([\\d.]+)"
    ]
  },
  "datatables": {
    "name": "DataTables",
    "cats": [
      "js-libraries"
    ],
    "description": "jQuery 表格增强插件",
    "website": "https://datatables.net",
    "color": "#3b82f6",
    "implies": [
      "jquery"
    ],
    "version": "\\1",
    "js": {
      "jQuery.fn.dataTable": ""
    },
    "jsNames": {
      "re": "^DataTable$",
      "w": 2.5
    },
    "scriptSrc": [
      "datatables(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|datatables/",
      "datatables@([\\d.]+)"
    ],
    "linkSrc": [
      "datatables(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css|datatables/",
      "datatables@([\\d.]+)"
    ]
  },
  "aos": {
    "name": "AOS (Animate On Scroll)",
    "cats": [
      "js-libraries"
    ],
    "description": "滚动进入视口动画库",
    "website": "https://michalsnik.github.io/aos/",
    "color": "#14b8a6",
    "version": "\\1",
    "jsNames": {
      "re": "^AOS$",
      "w": 3
    },
    "scriptSrc": [
      "aos(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "aos/([\\d.]+)/",
      "aos@([\\d.]+)"
    ],
    "linkSrc": [
      "aos(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css",
      "aos/([\\d.]+)/",
      "aos@([\\d.]+)"
    ],
    "html": {
      "re": "data-aos(?:-[a-z-]+)?=",
      "w": 3
    }
  },
  "animate-css": {
    "name": "Animate.css",
    "cats": [
      "js-libraries"
    ],
    "description": "CSS 关键帧动画库",
    "website": "https://animate.style",
    "color": "#f43f5e",
    "version": "\\1",
    "linkSrc": [
      "animate(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css|animate\\.css",
      "cdnjs\\.cloudflare\\.com/ajax/libs/animate\\.css/([\\d.]+)",
      "animate@([\\d.]+)"
    ],
    "html": [
      {
        "re": "class=[\"'][^\"']*\\banimate__animated\\b",
        "w": 3
      },
      {
        "re": "class=[\"'][^\"']*\\banimated\\s+(?:fade|bounce|zoom|slide|flip|rotate)[A-Za-z]*\\b",
        "w": 1.2
      }
    ]
  },
  "lottie": {
    "name": "Lottie",
    "cats": [
      "js-libraries"
    ],
    "description": "Airbnb JSON 动画渲染库",
    "website": "https://airbnb.io/lottie/",
    "color": "#00c4b3",
    "version": "\\1",
    "js": {
      "lottie.version": "([\\d.]+)"
    },
    "jsNames": {
      "re": "^lottie$|^bodymovin$",
      "w": 3
    },
    "scriptSrc": [
      "lottie(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|lottie-web",
      "bodymovin(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "lottie@([\\d.]+)",
      "bodymovin@([\\d.]+)"
    ]
  },
  "hammerjs": {
    "name": "Hammer.js",
    "cats": [
      "js-libraries"
    ],
    "description": "触摸手势识别库",
    "website": "https://hammerjs.github.io",
    "color": "#e91e63",
    "version": "\\1",
    "js": {
      "Hammer": ""
    },
    "jsNames": {
      "re": "^Hammer$",
      "w": 3
    },
    "scriptSrc": [
      "hammer(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "hammerjs",
      "hammer@([\\d.]+)"
    ]
  },
  "slick": {
    "name": "Slick",
    "cats": [
      "js-libraries"
    ],
    "description": "jQuery 响应式轮播库",
    "website": "https://kenwheeler.github.io/slick/",
    "color": "#ff6b81",
    "implies": [
      "jquery"
    ],
    "version": "\\1",
    "js": {
      "jQuery.fn.slick": ""
    },
    "scriptSrc": [
      "slick(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|slick-carousel/",
      "slick@([\\d.]+)"
    ],
    "linkSrc": [
      "slick(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css|slick-carousel/",
      "slick@([\\d.]+)"
    ]
  },
  "leaflet": {
    "name": "Leaflet",
    "cats": [
      "js-libraries"
    ],
    "description": "开源交互式地图库",
    "website": "https://leafletjs.com",
    "color": "#199900",
    "version": "\\1",
    "js": {
      "L.version": "^([\\d.]+)$"
    },
    "scriptSrc": [
      "leaflet(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|leaflet/",
      "leaflet@([\\d.]+)"
    ],
    "linkSrc": [
      "leaflet(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css|leaflet/",
      "leaflet@([\\d.]+)"
    ]
  },
  "mapbox-gl": {
    "name": "Mapbox GL JS",
    "cats": [
      "js-libraries"
    ],
    "description": "Mapbox 矢量地图渲染库",
    "website": "https://docs.mapbox.com/mapbox-gl-js/",
    "color": "#4264fb",
    "version": "\\1",
    "js": {
      "mapboxgl.version": "^([\\d.]+)$"
    },
    "jsNames": {
      "re": "^mapboxgl$",
      "w": 3
    },
    "scriptSrc": [
      "mapbox-gl(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|mapbox-gl/",
      "mapbox-gl@([\\d.]+)"
    ],
    "linkSrc": [
      "mapbox-gl(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css|mapbox-gl/",
      "mapbox-gl@([\\d.]+)"
    ]
  },
  "videojs": {
    "name": "Video.js",
    "cats": [
      "js-libraries"
    ],
    "description": "HTML5 视频播放器",
    "website": "https://videojs.com",
    "color": "#00a9e0",
    "version": "\\1",
    "js": {
      "videojs.VERSION": "^([\\d.]+)$",
      "videojs": ""
    },
    "jsNames": {
      "re": "^videojs$",
      "w": 3
    },
    "scriptSrc": [
      "video(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|videojs/",
      "video@([\\d.]+)",
      "video\\.js/([\\d.]+)/",
      "video\\.js@([\\d.]+)"
    ],
    "linkSrc": [
      "video-js(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css|videojs/",
      "video-js@([\\d.]+)"
    ]
  },
  "plyr": {
    "name": "Plyr",
    "cats": [
      "js-libraries"
    ],
    "description": "轻量 HTML5 媒体播放器",
    "website": "https://plyr.io",
    "color": "#00b3ff",
    "version": "\\1",
    "jsNames": {
      "re": "^Plyr$",
      "w": 3
    },
    "scriptSrc": [
      "plyr(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|plyr/",
      "plyr@([\\d.]+)"
    ],
    "linkSrc": [
      "plyr(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css|plyr/",
      "plyr@([\\d.]+)"
    ]
  },
  "highlightjs": {
    "name": "Highlight.js",
    "cats": [
      "js-libraries"
    ],
    "description": "代码语法高亮库",
    "website": "https://highlightjs.org",
    "color": "#f59e0b",
    "version": "\\1",
    "jsNames": {
      "re": "^hljs$",
      "w": 3
    },
    "scriptSrc": [
      "highlight(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|highlight\\.js",
      "highlight@([\\d.]+)",
      "highlight\\.js/([\\d.]+)/",
      "highlight\\.js@([\\d.]+)"
    ],
    "linkSrc": [
      "highlight(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css|highlight\\.js|github\\.min\\.css",
      "highlight@([\\d.]+)"
    ]
  },
  "prismjs": {
    "name": "Prism",
    "cats": [
      "js-libraries"
    ],
    "description": "轻量代码语法高亮库",
    "website": "https://prismjs.com",
    "color": "#6c47ff",
    "version": "\\1",
    "jsNames": {
      "re": "^Prism$",
      "w": 3
    },
    "scriptSrc": [
      "prism(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|prism\\.js",
      "prism@([\\d.]+)"
    ],
    "linkSrc": [
      "prism(?:[-.@]([\\d.]+))?(?:\\.min)?\\.css|prism\\.js",
      "prism@([\\d.]+)"
    ]
  },
  "marked": {
    "name": "Marked",
    "cats": [
      "js-libraries"
    ],
    "description": "Markdown 解析器",
    "website": "https://marked.js.org",
    "color": "#111827",
    "version": "\\1",
    "jsNames": {
      "re": "^marked$",
      "w": 3
    },
    "scriptSrc": [
      "marked(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|marked/",
      "marked@([\\d.]+)"
    ]
  },
  "dompurify": {
    "name": "DOMPurify",
    "cats": [
      "js-libraries"
    ],
    "description": "HTML 净化与 XSS 防护库",
    "website": "https://github.com/cure53/DOMPurify",
    "color": "#0ea5e9",
    "version": "\\1",
    "js": {
      "DOMPurify": ""
    },
    "jsNames": {
      "re": "^DOMPurify$",
      "w": 3
    },
    "scriptSrc": [
      "purify(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|dompurify",
      "purify@([\\d.]+)"
    ]
  },
  "socketio": {
    "name": "Socket.IO",
    "cats": [
      "js-libraries"
    ],
    "description": "实时双向事件通信库",
    "website": "https://socket.io",
    "color": "#010101",
    "version": "\\1",
    "js": {
      "io": ""
    },
    "scriptSrc": [
      "socket\\.io[-.@/]([\\d.]+)",
      "socket\\.io(?:\\.min)?\\.js(?:\\?|$)"
    ]
  },
  "requirejs": {
    "name": "RequireJS",
    "cats": [
      "js-libraries"
    ],
    "description": "AMD 模块加载器",
    "website": "https://requirejs.org",
    "color": "#2563eb",
    "version": "\\1",
    "js": {
      "requirejs": ""
    },
    "jsNames": {
      "re": "^requirejs$",
      "w": 2
    },
    "scriptSrc": [
      "require(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|requirejs(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js",
      "require@([\\d.]+)",
      "requirejs@([\\d.]+)"
    ],
    "html": {
      "re": "data-main=[\"'][^\"']+\\.js[\"']",
      "w": 2
    }
  },
  "styled-components": {
    "name": "styled-components",
    "cats": [
      "js-libraries"
    ],
    "description": "React CSS-in-JS 样式库",
    "website": "https://styled-components.com",
    "color": "#db7093",
    "implies": [
      "react"
    ],
    "version": "\\1",
    "html": [
      {
        "re": "data-styled-version=[\"']([\\d.]+)[\"']",
        "w": 3
      },
      {
        "re": "data-styled(?:\\s|>|=)",
        "w": 3
      }
    ]
  },
  "pixijs": {
    "name": "PixiJS",
    "cats": [
      "js-libraries"
    ],
    "description": "2D WebGL 渲染引擎",
    "website": "https://pixijs.com",
    "color": "#e91e63",
    "version": "\\1",
    "js": {
      "PIXI.VERSION": "^([\\d.]+)$"
    },
    "jsNames": {
      "re": "^PIXI$",
      "w": 3
    },
    "scriptSrc": [
      "pixi(?:[-.@]([\\d.]+))?(?:\\.min)?\\.js|pixijs",
      "pixi@([\\d.]+)",
      "pixi\\.js/([\\d.]+)/",
      "pixi\\.js@([\\d.]+)"
    ]
  }
};

  root.TechDB = { CATEGORIES: CATEGORIES, TECHNOLOGIES: TECHNOLOGIES };
})(typeof globalThis !== 'undefined' ? globalThis : self);
