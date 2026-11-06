# NixOS module: services.secret-guard
#
# 职责: 把 secret-guard 二进制装成 systemd service, 并提供两代配置姿势:
#   1. 结构化选项 (推荐): providers / secrets.entries / redact / auth / usage /
#      upstreamTimeouts / allowedDomains / privacyScan — 未显式设 configFile 时自动经 ./render.nix 生成
#      secret-guard.toml (eval 期校验内置, 字段名与 src serde schema 同步
#      契约见 render.nix 文件头);
#   2. 手写 toml (escape hatch): 显式设 configFile 完全接管, 适配生成器覆盖不了
#      的字段 ([redact] 三降级开关 / global_mock_prefix 等调参).
#   两代互斥 (同设 throw), 双缺也 throw (保留历史必填语义的兜底).
#
# 关键设计:
# - 固定 user/group = "secret-guard" (非 DynamicUser): sops-nix 等外部模块在 eval
#   时需要 resolve owner.group (DynamicUser 在 eval 时无 user 记录).
# - 不负责 secret 解密: 结构化选项的 *File 字段 (apiKeyFile/valueFile/
#   clientSecretFile/keyFile) 是纯路径直通 (与上游 toml *_file 字段 1:1), sops /
#   systemd LoadCredential 注入姿势由部署侧决定 (见 docs/deployment-nixos.md).
# - resolvedConfigFile 只读选项暴露实际传给 --config 的路径 (用户 configFile 或
#   自动 render 产物), 供调试 (cat 生成的 toml) 与测试消费.
#
# 加固: NoNewPrivileges + ProtectSystem=strict 等 (参考 systemd.exec(5) hardening).
# ProtectSystem=strict 不影响读 /run/credentials/ (LoadCredential 标准注入路径)
# 也不影响 StateDirectory = "secret-guard" (mode 0750).
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.secret-guard;

  # auth 段是否被使用 (四项任一非默认). apiKeys/oidc 在 enable=false 时也可配 —
  # 上游"只认证, 不隔离"哲学: key 池无条件加载. secureCookie 同理可先行配置
  # (仅影响 OIDC session cookie, enable=false 时无行为但配置合法).
  authUsed =
    cfg.auth.enable || cfg.auth.oidc != null || cfg.auth.apiKeys != [ ] || cfg.auth.secureCookie;

  # [redact] 段是否被使用 (redactedHeaders 非空). 不参与 structuredUsed: 单设
  # header 名单而无 provider/secrets/auth/usage 仍是"缺配置" — 名单只是脱敏调参,
  # 不构成网关有内容可跑的配置存在性 (与 upstreamTimeouts 同理).
  redactUsed = cfg.redact.redactedHeaders != [ ];

  # [privacy_scan] 段是否被使用 (mode 偏离 serde 默认 off). 不参与 structuredUsed:
  # 单开隐私扫描而无 provider/secrets/auth/usage 仍是"缺配置" — 扫描器只是旁路
  # 增强, 不构成网关有内容可跑的配置存在性 (与 redactUsed 同理).
  privacyScanUsed = cfg.privacyScan.mode != "off";

  # render 的 privacy_scan 入参: off (serde default) → null (跳过 [privacy_scan]
  # 段); 非 off → 直接透传 submodule (mode 无重命名, 与 usageArg/timeoutsArg 同型).
  privacyScanArg = if privacyScanUsed then cfg.privacyScan else null;

  # usage 段的 serde 默认值 (src/config.rs UsageConfig::default 的 nix 镜像,
  # 改上游默认时同步). 用途: ① 判定 usage 是否被使用 (深比较); ② option default
  # 的单一来源 (字面量只在此声明一次, 三份同步从结构上收敛为两份);
  # ③ render 传参 (全默认 → null → 不渲染段, serde default 兜底).
  usageDefaults = {
    enable = true;
    retentionDays = 90;
    pricingUrl = "https://models.dev/api.json";
    pricingRefreshSecs = 86400;
    pricingOverride = { };
  };

  # usage 段是否被使用 (任一字段偏离默认; 深比较 submodule 合并值与默认结构).
  usageUsed = cfg.usage != usageDefaults;

  # render 的 usage 入参: 全默认 → null (跳过 [usage] 段); 偏离默认 → 全量渲染
  # (显式优于隐式). 与 authArg 对称的具名绑定.
  usageArg = if usageUsed then cfg.usage else null;

  # 上游超时段的 serde 默认值 (src/config.rs ServerConfig::default 的 nix 镜像,
  # 改上游默认时同步 — 与 usageDefaults 同模式). 用途: ① option default 的单一
  # 来源; ② 判定超时是否被使用 (深比较); ③ render 传参 (全默认 → null → 不渲染
  # 超时行, serde default 兜底).
  upstreamTimeoutsDefaults = {
    connectTimeoutSecs = 15;
    responseHeaderTimeoutSecs = 3600;
    nonstreamResponseHeaderTimeoutSecs = 3600;
    streamIdleTimeoutSecs = 3600;
  };

  # 超时段是否被使用 (任一字段偏离默认). 不参与 structuredUsed: 单设超时而无
  # provider/secrets/auth/usage 仍是"缺配置" (throw) — 超时只是 server 段调参,
  # 不构成网关有内容可跑的配置存在性.
  timeoutsUsed = cfg.upstreamTimeouts != upstreamTimeoutsDefaults;

  # render 的超时入参: 全默认 → null (跳过超时行); 偏离默认 → 全量渲染四行
  # (显式优于隐式, 与 usageArg 对称).
  timeoutsArg = if timeoutsUsed then cfg.upstreamTimeouts else null;

  # 结构化选项是否被使用 (任一非默认).
  structuredUsed = cfg.providers != { } || cfg.secrets.entries != [ ] || authUsed || usageUsed;

  # socket activation (#242 建议②) 是否整体生效 (服务启用且开关打开).
  socketActivated = cfg.enable && cfg.socketActivation.enable;

  # ListenStream 地址: host 为 IPv6 字面量 (含冒号) 时按 systemd ListenStream 语法
  # 包 [] — 裸 IPv6 的冒号会被 systemd 解析为 host:port 分隔歧义; hostname 与
  # IPv4 字面量不含冒号, 直拼.
  listenStreamAddr =
    if lib.hasInfix ":" cfg.host then
      "[${cfg.host}]:${toString cfg.port}"
    else
      "${cfg.host}:${toString cfg.port}";

  # render 的 auth 入参: auth 全默认时传 null (跳过 [auth] 段), 否则传完整结构
  # (选项 enable → toml enabled 的命名映射在此完成).
  authArg =
    if authUsed then
      {
        enabled = cfg.auth.enable;
        inherit (cfg.auth) oidc apiKeys;
        secureCookie = cfg.auth.secureCookie;
      }
    else
      null;

  renderedConfig = pkgs.writeText "secret-guard.toml" (
    import ./render.nix {
      inherit lib;
      inherit (cfg)
        host
        port
        providers
        allowedDomains
        ;
      upstreamTimeouts = timeoutsArg;
      secretsEntries = cfg.secrets.entries;
      redactedHeaders = cfg.redact.redactedHeaders;
      privacyScan = privacyScanArg;
      auth = authArg;
      usage = usageArg;
    }
  );

  # configFile 三态: 显式路径 (手写接管) / 结构化自动 render / 双缺 throw.
  # 显式 + 结构化同设 → throw (互斥): 手写会静默胜出, 几乎肯定是迁移残留.
  # 互斥守卫涵盖 upstreamTimeouts (虽不计入 structuredUsed): 手写 configFile
  # 下超时设置会无声丢失, 与 "显式 + usage 偏离" 同属迁移残留形态. redact
  # (redactedHeaders) 同理 — 手写接管下脱敏名单会无声丢失; privacyScan
  # (mode) 同理 — 手写接管下扫描开关会无声丢失.
  resolvedConfigFile =
    if cfg.configFile != null then
      lib.throwIf
        (structuredUsed || timeoutsUsed || redactUsed || privacyScanUsed || cfg.allowedDomains != [ ])
        "services.secret-guard: configFile 与结构化选项 (providers/secrets.entries/redact/auth/usage/upstreamTimeouts/allowedDomains/privacyScan) 互斥, 二选一 — 手写 toml 是完全接管, 与自动 render 会静默竞争"
        cfg.configFile
    else if structuredUsed then
      renderedConfig
    else
      throw "services.secret-guard: 缺配置 — configFile (手写 toml) 与结构化选项 (providers/secrets.entries/auth/usage) 至少设其一";
in
{
  options.services.secret-guard = {
    enable = lib.mkEnableOption "secret-guard: lightweight LLM gateway that prevents secret leakage";

    package = lib.mkOption {
      type = lib.types.package;
      # 默认档二进制 + oidc feature override (#276): NixOS 部署形态默认带完整
      # 认证功能 (部署侧 [auth] 随时可启用, 无需换二进制). 基线 package
      # (pkgs.secret-guard, release 归档同源) 保持默认档 — 默认档构建图收缩的
      # 收益留给最小化场景 (overlay / release 用户自行 override 同款).
      default = pkgs.secret-guard.override { buildFeatures = [ "oidc" ]; };
      defaultText = lib.literalExpression "pkgs.secret-guard.override { buildFeatures = [ \"oidc\" ]; }";
      description = ''
        secret-guard 二进制 package. 默认取 nixpkgs overlay 暴露的 `pkgs.secret-guard`
        并开启 cargo feature `oidc` (OIDC 登录链编译进二进制 — NixOS 部署形态默认
        完整功能; 该 overlay 由本 flake 的 `nixosModules.default` 自动注入).
        若要在非本 flake 的环境中使用, 可手动通过 flake 的 packages output 引用.
      '';
    };

    host = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1";
      description = ''
        监听地址. 默认仅本机可见, 因为 secret-guard 通常作为本地 LLM SDK 的代理.
        若要让局域网内其他主机访问, 设为 "0.0.0.0" 并同时 openFirewall = true.
      '';
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 18787;
      description = "监听端口.";
    };

    allowedDomains = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = ''
        SEC-7 Host guard 信任域名 ([server] allowed_domains), 反代 + 域名部署形态:
        经反向代理以域名 (如 sg.example.com) 暴露 secret-guard 时, 反代保留原始
        Host (proxy_set_header Host $host) 并在此声明该域名, 域名 Host/Origin 即放行
        (端口宽松). 未声明的域名形式 Host 一律 403 (防 DNS rebinding — 攻击者的
        域名进不了这份用户手写的名单). 条目归一化: trim + 小写; 含 : 的形态
        (host:port / 裸 IPv6) / IP 字面量 / localhost / 空串条目无意义, 启动时
        WARN 跳过. 空 (默认) = 拒绝所有域名.
      '';
    };

    configFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        指向手写 `secret-guard.toml` (声明式 static 配置) — **escape hatch, 完全接管**.

        与结构化选项 (providers / secrets.entries / redact / auth / usage /
        upstreamTimeouts / allowedDomains / privacyScan) 互斥, 同设会在 eval 期 throw; 两者都
        不设也 throw. 未设此选项且结构化选项有内容时,
        自动经 ./render.nix 生成 toml (结果暴露在 `services.secret-guard.resolvedConfigFile`).

        手写场景推荐 `pkgs.writeText` 生成纯文本 toml (可进 nix store, 调试可直接
        `cat`), 并让 toml 中的 `api_key_file` / `value_file` 字段引用外部 secret 路径
        (sops.secrets 或 systemd LoadCredential 注入), 保持 toml 本身不含敏感数据.

        仅在用历史姿势 `api_key = "sk-..."` 时才需要 sops.templates 渲染整个 toml
        (不推荐, 调试不便且依赖 sops.templates 副作用).
      '';
    };

    resolvedConfigFile = lib.mkOption {
      type = lib.types.path;
      readOnly = true;
      description = ''
        实际传给 `--config` 的路径 (只读): 用户显式设置的 configFile, 或结构化选项
        自动 render 的产物. 调试时可直接 `cat` 查看生成的 toml; 测试消费见
        nix/tests/module-eval.nix.
      '';
    };

    stateFile = lib.mkOption {
      type = lib.types.path;
      default = "/var/lib/secret-guard/state.toml";
      description = ''
        指向 `secret-guard.state.toml` (dynamic 状态, 由 WebUI 写回).
        默认放在 systemd StateDirectory 下, 跨重启保留.
      '';
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "是否在防火墙开放端口 (仅 host != 127.0.0.1 时有意义).";
    };

    socketActivation = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          systemd socket activation (#242 建议②, 默认关闭): 由 systemd 持有监听
          socket (同名 `secret-guard.socket` unit, ListenStream = host:port),
          服务经 LISTEN_FDS 从 fd 接管端口. 收益: 服务重启 (nixos-rebuild switch)
          期间新连接在 socket backlog 排队而非被 RST — 停机窗口不再受
          "消费方最小重试窗口" 约束, `TimeoutStopSec` 也可放心调长让 in-flight
          LLM 流跑完再退 (默认 15s 是无 socket activation 时的妥协, 开启后可
          覆写更长). service 侧自动接线 requires/after socket unit; 上游 Rust
          侧检测环境变量自动接管, 无环境变量的常规部署行为零变化 (fail-open).
          详见 docs/deployment-nixos.md "socket activation" 段.
        '';
      };
    };

    # 上游超时四项: 合理取值随部署网络环境差异大 (本地 ollama vs 公网高延迟
    # 上游), 故整体可配置. 类型对齐上游 u64 (ints.unsigned, 0 合法 = 无限).
    # 量纲与分档语义的完整论证见 src/config.rs ServerConfig 字段注释
    # (流式 TTFT 档 vs 非流式整响应档, #175).
    upstreamTimeouts = {
      connectTimeoutSecs = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = upstreamTimeoutsDefaults.connectTimeoutSecs;
        description = ''
          上游 DNS+TCP+TLS 握手超时秒 ([server] upstream_connect_timeout_secs).
          正常 < 3s; 异常 (上游不可达/网络黑洞) 时该超时让 secret-guard 快速失败
          而非永久挂死. 0 = 无限 (reqwest 默认行为, 不建议).
        '';
      };

      responseHeaderTimeoutSecs = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = upstreamTimeoutsDefaults.responseHeaderTimeoutSecs;
        description = ''
          流式请求 (显式 stream=true) 的响应头到达超时秒 ([server]
          upstream_response_header_timeout_secs). 防挂兜底量纲 (2026-09-23 裁决),
          非时长上界 — 深度思考 / 大上下文 prefill / relay 伪流式下响应头可远超
          旧默认 60s. 连接活性检测归 TCP keepalive (reqwest 默认参数, 分区 /
          NAT 黑洞亚分钟级判死 → 502). 0 = 无限.
        '';
      };

      nonstreamResponseHeaderTimeoutSecs = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = upstreamTimeoutsDefaults.nonstreamResponseHeaderTimeoutSecs;
        description = ''
          非流式请求的响应头到达超时秒 ([server]
          upstream_nonstream_response_header_timeout_secs), 整响应量纲 — 非流式
          响应头要等整个响应生成完才返回.

          防挂兜底量纲 (2026-09-23 裁决): 生成完成前零字节流动, 网关侧无法区分
          "慢生成"与"hang 死", 任何墙钟都会误杀超过它的合法慢生成 (#175 与
          agent-service#130: 思考模型大首轮 >300s 被掐断 → 消费方重试风暴;
          误杀 = 3 倍账单), 故默认 3600 只兜终态. 连接活性检测归 TCP keepalive;
          若所有消费方都有自身超时预算兜底 (客户端断连会取消上游请求), 可设
          0 (无限) 拆墙 — 让"慢"的判定权归消费方/上游.
        '';
      };

      streamIdleTimeoutSecs = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = upstreamTimeoutsDefaults.streamIdleTimeoutSecs;
        description = ''
          流式响应相邻 chunk 空闲超时秒 ([server]
          upstream_stream_idle_timeout_secs). 防挂兜底量纲 — "连接活着但无数据"
          不构成 hang 证据 (思考静默 / relay 攒批是合法慢, 2026-09-23 裁决);
          NAT 黑洞由 TCP keepalive 判死. 0 = 无限.
        '';
      };
    };

    providers = lib.mkOption {
      type = lib.types.attrsOf (
        lib.types.submodule {
          options = {
            name = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              description = "可选人类可读名称 (WebUI 显示).";
            };
            enable = lib.mkOption {
              type = lib.types.bool;
              default = true;
              description = "是否启用 (映射 toml enabled; false 时转发到该 provider 返回 503).";
            };
            tomlComment = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ ];
              description = "生成 toml 中该 provider 块前的注释行 (来源/用途说明, 随配置声明走 SSOT; 须单行).";
            };
            kind = lib.mkOption {
              type = lib.types.enum [
                "direct"
                "router"
                "pool"
              ];
              description = "构造判别: direct=直连上游 (endpoints 多协议端点表 + 共享 apiKey*) / router=虚拟路由表 (routes) / pool=套餐池 (members, 窗口限额耗尽自动 failover).";
            };
            endpoints = lib.mkOption {
              type = lib.types.listOf (
                lib.types.submodule {
                  options = {
                    protocol = lib.mkOption {
                      type = lib.types.enum [
                        "openai"
                        "anthropic"
                        "gemini"
                        "ollama"
                        "openai-responses"
                      ];
                      description = "该端点的协议 (ingress 精确匹配 → 同协议透传; 其余 ingress 命中其它端点或 fallback 首条走跨协议翻译). 同一 provider 内每协议至多一条 (render 层 fail-fast, 对齐上游 validate).";
                    };
                    baseUrl = lib.mkOption {
                      type = lib.types.str;
                      description = "该端点的上游 base URL, 须 http(s):// 开头且末尾不带 / (render 层 fail-fast, 对齐上游 validate_base_url).";
                    };
                    commonUri = lib.mkOption {
                      type = lib.types.nullOr lib.types.str;
                      default = null;
                      description = ''
                        端点布局断言 (三段式 base + common_uri + request_uri 的中段),
                        两个消费面: 模型清单合成 fetch, 以及跨协议翻译的出站 URL
                        (effective_common_uri, #260 — 版本前缀已含的上游不再拼出
                        双版本段). 同协议透传不受影响 (rest 原样流过).
                        null = 未探测 (fetch 侧候选序列现场推导, 翻译侧启发式
                        兜底并打 INFO 提示); "" = 版本前缀已含 (智谱等国产系,
                        models 端点 = base + /models); "/v1" = 裸根布局 (官方
                        OpenAI/Anthropic 形态). 值域校验 render 层 fail-fast
                        (对齐上游 Endpoint validate).
                      '';
                    };
                  };
                }
              );
              default = [ ];
              description = ''
                kind=direct 的有序端点表 (渲染为 [[providers.endpoints]] 段, 与
                [[providers.routes]] 同型): 至少一条 (空表 render 层 throw, 对齐上游
                validate "at least one endpoint"), 每协议至多一条; 数组序 = fallback
                序 — 首条是默认端点, ingress 协议无精确匹配时兜底走跨协议翻译.
                所有端点共享 provider 级 apiKey/apiKeyFile (一份凭证服务多协议).
              '';
            };
            apiKey = lib.mkOption {
              type = lib.types.str;
              default = "";
              description = "内联 api key 直值 — 仅用于非敏感场景 (toml 会明文携带该值); 敏感凭据一律走 apiKeyFile. 与 apiKeyFile 互斥 (render 层同设即 throw, 与上游 validate 的互斥语义对齐).";
            };
            apiKeyFile = lib.mkOption {
              type = lib.types.nullOr lib.types.path;
              default = null;
              description = "api key 文件路径 (与上游 api_key_file 字段 1:1 纯路径直通, 每次转发时读取并 trim). 敏感凭据推荐走此通道: sops.secrets 路径或 systemd LoadCredential 注入路径 (姿势见 docs/deployment-nixos.md), 保持 toml 本身脱敏.";
            };
            routes = lib.mkOption {
              type = lib.types.listOf (
                lib.types.submodule {
                  options = {
                    modelPattern = lib.mkOption {
                      type = lib.types.str;
                      description = "model 名通配符 (仅 '*' 是元字符, 其余字面匹配).";
                    };
                    target = lib.mkOption {
                      type = lib.types.str;
                      description = "目标 provider id (可链式指向另一 router; render 层校验存在性 + 环检测).";
                    };
                    upstreamModel = lib.mkOption {
                      type = lib.types.nullOr lib.types.str;
                      default = null;
                      description = "出站 model 重写值; null = 透传请求原 model.";
                    };
                    priority = lib.mkOption {
                      type = lib.types.nullOr lib.types.int;
                      default = null;
                      description = "优先级 (越大越优先, 并列按列表序); null = 该路由禁用 (省略 priority 行).";
                    };
                  };
                }
              );
              default = [ ];
              description = "kind=router 的路由表 (上游 validate 要求非空).";
            };
            members = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ ];
              description = "kind=pool 的成员列表 (Direct provider id, 每成员 = 一份独立套餐凭证). 顺序 failover: 列表序即优先级, 正常全打第一个可用成员. render 层校验存在性 + 环检测 (上游 validate 拒绝空表/自环).";
            };
            exhaust = lib.mkOption {
              type = lib.types.nullOr (
                lib.types.submodule {
                  options = {
                    statuses = lib.mkOption {
                      # nullOr + default null: null = 不渲染该行 (上游字段级
                      # default 兜底), [] = 显式关闭 — nix 的 default = [] 无法
                      # 区分 "没配" 与 "配空", 会静默吞掉内置默认表 (M1 修复).
                      type = lib.types.nullOr (lib.types.listOf (lib.types.ints.between 0 65535));
                      default = null;
                      description = "status 触发线: 上游 HTTP status ∈ 此列表 → 耗尽. null = 省略行 (上游字段级默认 = 关闭); [] = 显式关闭通道 (与 null 等效但渲染为空数组); 非 null = 替换.";
                    };
                    codes = lib.mkOption {
                      type = lib.types.nullOr (lib.types.listOf lib.types.str);
                      default = null;
                      description = "body 码触发线 (error.code/error.type/error.status/顶层 code 四位置的字符串码). null = 省略行 (上游字段级默认 = 内置智谱窗口限额表 [\"1308\",\"1310\"]); [] = 显式关闭通道; 非 null = 替换 (想删默认表某个码 = 重抄剩余码).";
                    };
                    headers = lib.mkOption {
                      type = lib.types.nullOr (lib.types.listOf lib.types.str);
                      default = null;
                      description = "header 触发线 \"name=value\" 精确匹配 (name 大小写不敏感). null = 省略行 (上游字段级默认 = 内置 Claude 订阅 unified 两项); [] = 显式关闭通道; 非 null = 替换.";
                    };
                  };
                }
              );
              default = null;
              description = "kind=pool 的耗尽信号配置 (三通道 OR). null = 省略整段 = 上游内置窗口限额默认表; 非 null 时按字段渲染 — 字段 null 省略行 (保留上游该通道默认), 字段 [] 显式关闭, 字段非空替换.";
            };
            cooldownSecs = lib.mkOption {
              type = lib.types.nullOr lib.types.ints.unsigned;
              default = null;
              description = "kind=pool 的兜底闹钟时长 (秒): 信号命中但解析不出精确恢复时刻时成员挂起 now+cooldown. null = 省略 = 上游默认 60.";
            };
            policy = lib.mkOption {
              type = lib.types.nullOr (
                lib.types.enum [
                  "sequential"
                  "fefo"
                ]
              );
              default = null;
              description = ''
                kind=pool 的成员选择策略 (v2 池调度). null = 省略 = 上游默认
                sequential (列表序 failover, 现状兼容). "fefo" = 瓶颈窗口 FEFO:
                遥测可见的 eligible 成员按 "仍有余额的最长周期窗口" 的重置时刻
                升序 (越早重置越优先 — 易腐库存先出); 遥测缺失成员保持列表序
                兜底; 闹钟语义恒优先. 需配合 telemetry 启用方有排序键.
              '';
            };
            telemetry = lib.mkOption {
              type = lib.types.nullOr (
                lib.types.submodule {
                  options = {
                    enable = lib.mkOption {
                      type = lib.types.bool;
                      default = false;
                      description = "成员配额遥测总开关 (默认关 — 零行为变化). 开启后 serve() 为该 pool spawn 后台 worker: 周期逐成员调上游 monitor API (错峰顺序发起, 连续失败指数退避), 结果供 FEFO 排序 / 续窗判定 / WebUI 窗口表消费.";
                    };
                    intervalSecs = lib.mkOption {
                      type = lib.types.nullOr lib.types.ints.unsigned;
                      default = null;
                      description = "轮询周期基准 (秒). null = 省略 = 上游默认 180; 连续失败时按 interval × 2^min(连败数,4) 指数退避.";
                    };
                    endpoint = lib.mkOption {
                      type = lib.types.nullOr lib.types.str;
                      default = null;
                      description = ''monitor API 端点. null = 省略 = 上游默认 "https://open.bigmodel.cn/api/monitor/usage/quota/limit" (智谱国内域; 国际域 api.z.ai 同路径可配覆盖). 鉴权口径 = 成员自身 api key 直传 Authorization 头 (无 Bearer 前缀 — 与 chat 端点不同, 上游事实).'';
                    };
                  };
                }
              );
              default = null;
              description = "kind=pool 的成员配额遥测 (v2). null = 省略整段 = 上游默认全关.";
            };
            keepAlive = lib.mkOption {
              type = lib.types.nullOr (
                lib.types.submodule {
                  options = {
                    enable = lib.mkOption {
                      type = lib.types.bool;
                      default = false;
                      description = "续窗 keep-alive 总开关 (默认关). 使用锚定 (tumbling) 窗口下, 非活跃出口的成员窗口重置后无流量重开即冻结 (补货节奏停摆); 开启后 worker 检测到窗口已重置且无自然流量, 在 flush + delaySecs 后以该成员 key 发最小 chat 请求 (1 token) 重开窗.";
                    };
                    model = lib.mkOption {
                      type = lib.types.nullOr lib.types.str;
                      default = null;
                      description = ''kick 请求的模型 (OpenAI chat 形态, 发往成员自身的 OpenAI 协议端点). null = 省略 = 上游默认 "glm-5.3-flash" (flash 档 — 廉价快回, 唯一目的是重开窗口).'';
                    };
                    maxTokens = lib.mkOption {
                      type = lib.types.nullOr lib.types.ints.unsigned;
                      default = null;
                      description = "kick 请求的 max_tokens. null = 省略 = 上游默认 1 (最小请求).";
                    };
                    delaySecs = lib.mkOption {
                      type = lib.types.nullOr lib.types.ints.unsigned;
                      default = null;
                      description = "flush 后的等待 ε (秒) — 让自然流量先重开窗, 避免不必要的 kick. null = 省略 = 上游默认 30.";
                    };
                    peakAvoidance = lib.mkOption {
                      type = lib.types.nullOr (
                        lib.types.submodule {
                          options = {
                            enable = lib.mkOption {
                              type = lib.types.bool;
                              default = false;
                              description = "峰时规避开关 (多倍计费窗口内推迟 kick).";
                            };
                            days = lib.mkOption {
                              type = lib.types.nullOr (
                                lib.types.listOf (
                                  lib.types.enum [
                                    "mon"
                                    "tue"
                                    "wed"
                                    "thu"
                                    "fri"
                                    "sat"
                                    "sun"
                                  ]
                                )
                              );
                              default = null;
                              description = ''峰时星期集合 (本地时区). null = 省略 = 上游默认 ["mon" "tue" "wed" "thu" "fri"]; [] = 永不峰时.'';
                            };
                            startHour = lib.mkOption {
                              type = lib.types.nullOr (lib.types.ints.between 0 23);
                              default = null;
                              description = "峰时起始小时 (含, 本地时区). null = 省略 = 上游默认 14.";
                            };
                            endHour = lib.mkOption {
                              type = lib.types.nullOr (lib.types.ints.between 1 24);
                              default = null;
                              description = "峰时结束小时 (不含; 24 = 到午夜). null = 省略 = 上游默认 18. render 层校验 startHour < endHour (对齐上游 validate).";
                            };
                          };
                        }
                      );
                      default = null;
                      description = "峰时规避 (kick 推迟窗口). null = 省略整段 = 上游默认 (关, 周一至周五 14-18 时配置形态).";
                    };
                  };
                }
              );
              default = null;
              description = "kind=pool 的续窗 keep-alive (v2). null = 省略整段 = 上游默认全关.";
            };
          };
        }
      );
      default = { };
      description = "provider 集 (attr 名 = provider id; attrsOf 跨模块/跨文件可合并, 各设各的 key). 渲染按 id 字典序, 字段校验 fail-fast 见 nix/render.nix.";
    };

    secrets = {
      entries = lib.mkOption {
        type = lib.types.listOf (
          lib.types.submodule {
            options = {
              id = lib.mkOption {
                type = lib.types.str;
                description = "secret 唯一 id (1..=64, 首字符字母数字, 其余 [A-Za-z0-9_-]).";
              };
              category = lib.mkOption {
                type = lib.types.enum [
                  "password"
                  "apikey"
                  "token"
                  "cookie"
                  "privatekey"
                  "email"
                  "phone"
                  "username"
                  "other"
                ];
                default = "apikey";
                description = "类别 (影响 mock 生成策略, 对齐上游 SecretCategory serde lowercase 命名). email/phone/username 触发拟真 mock 形状 (#410).";
              };
              strategy = lib.mkOption {
                type = lib.types.enum [
                  "redact"
                  "protect"
                  "placeholder"
                  "reject"
                  "monitor"
                ];
                default = "redact";
                description = "per-secret 处理策略 (对齐上游 SecretStrategy): redact = 替换为 mock (默认); reject = 请求中检测到即拒绝整个请求 (503, 零上游外发); placeholder = 替换为明示假值 [REDACTED:{id}] + 响应侧不还原 + 泄露蜜罐检测; monitor = 真值命中时原样放行 + 计入脱敏审计 (usage redacts 视图显示 \"(passthrough)\"), 适合 agent 需要真值工作的场景如 email (#410). protect 已搁置 (#305 完结决策) — nix 侧接受五值透传 (单一事实源: 值合法性由 rust validate 启动时报错挡下, 而非 eval 期), 选中会在启动时 fail-fast.";
              };
              valueFile = lib.mkOption {
                type = lib.types.path;
                description = "secret 明文文件路径 (与上游 value_file 1:1; 启动时一次性 resolve, 读不到 → fail-fast 启动失败). 保持 toml 脱敏的推荐通道.";
              };
            };
          }
        );
        default = [ ];
        description = "redact 保护清单 ([[secrets.entries]] 段): 这些 secret 会在 LLM 请求字节流中被扫描并替换为 mock, 防止 agent 泄漏到上游.";
      };
    };

    redact = {
      redactedHeaders = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = ''
          自定义敏感 header 名单 ([redact] redacted_headers, SEC-4): 追加进 WebUI
          record 脱敏名单的 header 名, 与硬编码黑名单并集. 上游启动时对条目
          trim + lowercase 归一化后按名**精确匹配** (非子串: 配 x-my-key 不波及
          x-my-key-v2), 仅影响 record 脱敏不影响转发字节. 空 (默认) = 仅硬编码
          黑名单, 行为不变. 空白条目在 eval 期 fail-fast (笔误).
        '';
      };
    };

    privacyScan = {
      mode = lib.mkOption {
        type = lib.types.enum [
          "off"
          "batch"
        ];
        default = "off";
        description = ''
          隐私旁路扫描档位 ([privacy_scan] mode, #257): batch = 对请求侧 pre-redact
          IR 做 pattern 旁路扫描, 「未被登记管理的 token 形状」告警进 WebUI Secrets
          tab「疑似未登记」面板 (已登记值排除; 红线: 不进转发链 / 永不拦截 /
          告警永不自动登记). off (默认) = 整段不渲染, WebUI 面板隐藏.
          静态档位 — 改动需重启服务生效 (WebUI 只能调组开关, 不能开总闸).
        '';
      };
    };

    auth = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "启用账号系统 ([auth] enabled): OIDC 登录 + SDK api key 鉴权. 默认单用户模式 (所有路由无认证). 注意 apiKeys/oidc 在 enable=false 时也可配置 — 上游会无条件加载静态 key 池 (预配后启用即生效).";
      };

      oidc = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.submodule {
            options = {
              issuerUrl = lib.mkOption {
                type = lib.types.str;
                description = "IdP issuer URL, 必须与 IdP metadata 的 issuer 逐字一致 (含/不含尾斜杠是不同值).";
              };
              clientId = lib.mkOption {
                type = lib.types.str;
                description = "OAuth2 client id.";
              };
              clientSecretFile = lib.mkOption {
                type = lib.types.nullOr lib.types.path;
                default = null;
                description = "client secret 文件路径 (与上游 client_secret_file 1:1). public client (PKCE 无 secret) 可省略.";
              };
              redirectUrl = lib.mkOption {
                type = lib.types.nullOr lib.types.str;
                default = null;
                description = "回调 URL, 必须与 IdP 侧注册值逐字节一致 (IdP 严格校验); 须以 /oauth2/callback 结尾 (只能换 scheme/host/port). 省略 = 由监听 host/port 派生.";
              };
            };
          }
        );
        default = null;
        description = "OIDC 接入参数 (auth.enable=true 时必填, render 层 fail-fast).";
      };

      apiKeys = lib.mkOption {
        type = lib.types.listOf (
          lib.types.submodule {
            options = {
              label = lib.mkOption {
                type = lib.types.str;
                description = "api key 展示标签 (如消费方名 opencode), 不得重复留空.";
              };
              key = lib.mkOption {
                type = lib.types.nullOr lib.types.str;
                default = null;
                description = "内联 api key 直值. 与 keyFile 恰设其一 (render 层 fail-fast).";
              };
              keyFile = lib.mkOption {
                type = lib.types.nullOr lib.types.path;
                default = null;
                description = "api key 文件路径 (与上游 key_file 1:1). 与 key 恰设其一.";
              };
            };
          }
        );
        default = [ ];
        description = "预填 SDK api key 列表 ([[auth.api_keys]] 段, 上游启动时 hash 后注入 key 池).";
      };

      secureCookie = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          session cookie 是否带 Secure flag ([auth] secure_cookie). 默认 false —
          本地 HTTP 开发必须 false (true 时浏览器不回传 cookie, OIDC 无法登录).
          经反向代理以 HTTPS 暴露 secret-guard 时应设 true (见
          docs/deployment-nixos.md "HTTPS 反向代理" 段). 仅 true 时渲染进 toml
          (false 是上游 serde default).
        '';
      };
    };

    usage = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = usageDefaults.enable;
        description = ''
          模型用量统计总开关 ([usage] enabled). false = 不采集不落盘 (record
          路径零开销). 全 usage 段保持默认时整段不渲染 (serde default 兜底).
        '';
      };

      retentionDays = lib.mkOption {
        type = lib.types.ints.u32;
        default = usageDefaults.retentionDays;
        description = "用量明细保留天数 ([usage] retention_days). 0 = 永久保留; 启动时按 ts 清理. 类型对齐上游 u32.";
      };

      pricingUrl = lib.mkOption {
        type = lib.types.str;
        default = usageDefaults.pricingUrl;
        description = "定价数据源 URL ([usage] pricing_url, models.dev api.json 格式; 可指向自托管镜像).";
      };

      pricingRefreshSecs = lib.mkOption {
        type = lib.types.ints.positive;
        default = usageDefaults.pricingRefreshSecs;
        description = "定价表刷新间隔秒 ([usage] pricing_refresh_secs; 故意加严: 类型拒 0, 上游 u64 接受但 0 会让每次查询都触发刷新打爆上游). 表过期后首个 usage 查询触发刷新.";
      };

      pricingOverride = lib.mkOption {
        type = lib.types.attrsOf (
          lib.types.submodule {
            options = {
              input = lib.mkOption {
                type = lib.types.float;
                description = "输入价 ($/1M tokens).";
              };
              output = lib.mkOption {
                type = lib.types.float;
                description = "输出价 ($/1M tokens).";
              };
              cacheRead = lib.mkOption {
                type = lib.types.nullOr lib.types.float;
                default = null;
                description = "缓存读价 ($/1M tokens). null = 省略字段, 上游回退按 input 价.";
              };
              cacheWrite = lib.mkOption {
                type = lib.types.nullOr lib.types.float;
                default = null;
                description = "缓存写价 ($/1M tokens). null = 省略字段, 上游回退按 1.25×input (Anthropic 惯例近似); 供应商缓存写免费时应显式设 0.0 (注意 types.float 不收整数字面量).";
              };
            };
          }
        );
        default = { };
        description = ''
          用户定价覆盖 ([usage.pricing_override], 键 = 聚合用 model 字符串).
          最高优先于 models.dev 远程表 — 典型场景: 套餐/包年入口在 models.dev
          登记为零价 (或域名消歧命中零价 vendor), 按官方 API 刊例价覆盖以真实
          反映消耗. 聚合 model 串取上游回显 model (计费模型), fallback 请求 model.
        '';
      };
    };
  };

  config = {
    services.secret-guard.resolvedConfigFile = resolvedConfigFile;

    users.users.secret-guard = lib.mkIf cfg.enable {
      isSystemUser = true;
      group = "secret-guard";
      home = "/var/lib/secret-guard";
      createHome = false;
    };
    users.groups.secret-guard = lib.mkIf cfg.enable { };

    systemd.services.secret-guard = lib.mkIf cfg.enable {
      description = "secret-guard: lightweight LLM gateway that prevents secret leakage";
      wantedBy = [ "multi-user.target" ];
      # socket activation (#242 建议②): requires+after socket unit — 保证 service
      # 启动时 socket unit 已持有端口, systemd 对同名 active socket 自动注入
      # LISTEN_FDS 供服务接管 (服务自身不 bind, 无端口冲突). 保留
      # wantedBy multi-user.target: 开机即启动 (不 lazy start) — socket activation
      # 的收益集中在 restart 窗口的 backlog 缓冲; 需要 lazy start 可自行覆写.
      after = [ "network.target" ] ++ lib.optionals socketActivated [ "secret-guard.socket" ];
      requires = lib.optionals socketActivated [ "secret-guard.socket" ];

      serviceConfig = {
        ExecStart = lib.concatStringsSep " " [
          "${cfg.package}/bin/secret-guard"
          "run"
          "--config"
          "${resolvedConfigFile}"
          "--state"
          "${cfg.stateFile}"
          "--host"
          "${cfg.host}"
          "--port"
          "${toString cfg.port}"
        ];
        Type = "simple";
        Restart = "on-failure";
        RestartSec = "5s";

        # 停机窗口契约 (#242): SIGTERM 后 axum graceful shutdown 无 drain 上限
        # (等 in-flight LLM 流排空, 可达数分钟), 不设此值时 systemd 默认 90s 兜底
        # → 停机窗口 ~96s, 超过消费方最小重试窗口 ~66s (opencode fork-retry:
        # 初次 + 5 次重试, 退避 2/4/8/16/30s) → 重试耗尽, agent 任务全灭.
        # LLM 网关的通用取舍: 新请求可用性 >> in-flight 完整性 (客户端对断流本就
        # 整请求重试恢复), 15s 让停机窗口稳居最小重试窗口内. mkDefault 可覆写.
        TimeoutStopSec = lib.mkDefault "15s";

        User = "secret-guard";
        Group = "secret-guard";

        # state.toml 持久化 (默认路径 /var/lib/secret-guard/state.toml)
        StateDirectory = "secret-guard";
        StateDirectoryMode = "0750";

        # 加固 (参考 systemd.exec(5) hardening defaults, 仅保留 secret-guard 需要的能力).
        # 注意: ProtectSystem=strict 不影响读 /run/credentials/ (systemd LoadCredential 的标准注入路径),
        # 也不影响 StateDirectory = "secret-guard" (自动以 user 拥有, mode 0750).
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" ];
        CapabilityBoundingSet = "";
        AmbientCapabilities = "";
      };
    };

    # socket activation (#242 建议②): systemd 持有监听 socket, 服务重启期间新连接
    # 进 backlog 排队而非被 RST (停机窗口语义与 TimeoutStopSec 的配合见
    # docs/deployment-nixos.md "socket activation" 段). socket unit 与 service 同名
    # (secret-guard.socket ↔ secret-guard.service) — systemd 自动关联传 fd.
    systemd.sockets.secret-guard = lib.mkIf socketActivated {
      description = "secret-guard socket (socket activation, #242)";
      wantedBy = [ "sockets.target" ];
      listenStreams = [ listenStreamAddr ];
    };

    networking.firewall.allowedTCPPorts = lib.mkIf (cfg.enable && cfg.openFirewall) [ cfg.port ];
  };
}
