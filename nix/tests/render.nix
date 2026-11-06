# 职责: nix/render.nix 纯渲染函数的契约测试 (flake check 经 checks.render-test 接入)
#
# 覆盖:
#   - 结构 round-trip: 生成物是合法 TOML (fromTOML), 字段名/嵌套与 src serde
#     定义吻合 (provider sum type (direct/router/pool) / direct 的多端点
#     endpoints[] (含 §5.2 逐字节锁定) / routes / pool 的
#     members+exhaust+cooldown_secs / auth (含 secure_cookie) /
#     secrets.entries / redact.redacted_headers / privacy_scan.mode /
#     usage 定价覆盖段)
#   - 确定性: providers 按 id 字典序输出
#   - 转义: 字符串值经 toJSON, 引号/反斜杠 round-trip 不损
#   - 路径直通: apiKeyFile / valueFile / clientSecretFile / keyFile 原样写入
#     (无 LoadCredential 派生 — 与 nixos 侧原型的语义差异)
#   - 布局: 文件单换行结尾, 头部注释存在
#   - fail-fast: sum type 违规 (含旧单端点字段残留, D1) / endpoints 卫生
#     (空表 / protocol 重复 / base_url / common_uri 值域) / id 卫生 / auth 互斥 /
#     usage 键卫生与负价 / pricingUrl 形状 / 悬空 target 与 pool member /
#     环检测 (含 pool 边) / redactedHeaders 空白条目 全部 eval 期 throw
#
# 模块接线 (选项 → configFile 自动生成) 的冒烟在 nix/tests/module-eval.nix,
# 本文件只测 render 纯函数. 语义断言 (priority null=禁用/并列列表序) 属上游
# 行为, 由 cargo 测试锁定, 不在此重复.
{
  lib,
  pkgs,
}:
let
  render = import ../render.nix;

  baseArgs = {
    inherit lib;
    host = "127.0.0.1";
    port = 18787;
    # attr 名故意非字母序, 验证输出按 id 字典序
    providers = {
      # 双端点 direct (multi-endpoint 契约样例): commonUri 一有一无 —
      # 覆盖 省略 (serde None, 未探测) 与 显式 "" (版本前缀已含) 两种形态
      b-upstream = {
        name = ''Z "quoted" \\ backslash'';
        kind = "direct";
        endpoints = [
          {
            protocol = "openai";
            baseUrl = "https://open.example.com/v4";
          }
          {
            protocol = "anthropic";
            baseUrl = "https://open.example.com/anthropic";
            commonUri = "";
          }
        ];
        apiKeyFile = "/run/secrets/llm__k_api_key";
      };
      a-router = {
        kind = "router";
        routes = [
          {
            modelPattern = "*";
            target = "b-upstream";
            priority = 100;
          }
          # 省略 upstreamModel/priority = 透传/禁用行
          {
            modelPattern = "gpt-*";
            target = "b-upstream";
          }
        ];
      };
      # pool 构造: members + exhaust 全三字段 + cooldownSecs (契约样例).
      c-pool = {
        kind = "pool";
        members = [ "b-upstream" ];
        exhaust = {
          statuses = [ 429 ];
          codes = [ "1308" ];
          headers = [ "anthropic-ratelimit-unified-5h-status=blocked" ];
        };
        cooldownSecs = 120;
        # v2 池调度全量样例: policy + 遥测 + 续窗 (含峰时规避嵌套段).
        policy = "fefo";
        telemetry = {
          enable = true;
          intervalSecs = 120;
          endpoint = "https://api.z.ai/api/monitor/usage/quota/limit";
        };
        keepAlive = {
          enable = true;
          model = "glm-4.5-flash";
          maxTokens = 2;
          delaySecs = 60;
          peakAvoidance = {
            enable = true;
            days = [
              "mon"
              "tue"
            ];
            startHour = 10;
            endHour = 12;
          };
        };
      };
    };
    secretsEntries = [
      {
        id = "llm__k_api_key";
        valueFile = "/run/secrets/llm__k_api_key";
      }
    ];
    # 非字母序 + 大小写混合 → 验证输出按字典序 (确定性); 归一化 (trim+lowercase)
    # 是上游启动行为, render 层原样写出
    redactedHeaders = [
      "z-vault-token"
      "X-My-Service-Key"
    ];
    auth = {
      enabled = true;
      secureCookie = true;
      oidc = {
        issuerUrl = "https://idp.example.com/v1/";
        clientId = "test-client";
        clientSecretFile = "/run/secrets/idp_client_secret";
        redirectUrl = "https://sg.example.com/oauth2/callback";
      };
      apiKeys = [
        {
          label = "opencode";
          keyFile = "/run/secrets/sdk_api_key";
        }
      ];
    };
    # usage 全字段形态: 覆盖两模型 — 键故意非字母序 (验证输出按字典序) + 一个
    # 含 '/' 与 '.' 的键 (验证 quoted key 形态), cache 字段一有一无 (验证省略)
    usage = {
      enable = true;
      retentionDays = 30;
      pricingUrl = "https://models.dev/api.json";
      pricingRefreshSecs = 3600;
      pricingOverride = {
        "zhipuai/glm-5.3" = {
          input = 1.4;
          output = 4.4;
          cacheRead = 0.26;
          cacheWrite = 0.0;
        };
        "glm-5.3" = {
          input = 1.4;
          output = 4.4;
        };
      };
    };
    # [privacy_scan] batch 档 (非默认形态 — 验证段渲染; 缺省 null 不渲染由
    # 专项断言覆盖)
    privacyScan = {
      mode = "batch";
    };
  };

  toml = render baseArgs;
  parsed = builtins.fromTOML toml;
  byId = builtins.listToAttrs (map (p: lib.nameValuePair p.id p) parsed.providers);
  # allowed_domains 非字母序输入 → 验证输出按字典序 (确定性)
  domainsToml = render (
    baseArgs
    // {
      allowedDomains = [
        "z.lan"
        "a.example.com"
      ];
    }
  );
  domainsParsed = builtins.fromTOML domainsToml;

  # eval 失败/成功断言: 契约核心是 "违规 → eval 失败 / 合法 → eval 通过"
  fails = e: !(builtins.tryEval e).success;
  renderFails = overrides: fails (render (baseArgs // overrides));
  renderOk = overrides: !fails (render (baseArgs // overrides));
  # 单 provider 覆盖的合并逻辑只声明一份 (失败/成功断言共用, 保留 kind 等其余
  # 字段, 保证 throw 源于被测字段)
  providerToml =
    id: overrides:
    render (
      baseArgs
      // {
        providers = baseArgs.providers // {
          ${id} = baseArgs.providers.${id} // overrides;
        };
      }
    );
  renderProviderFails = id: overrides: fails (providerToml id overrides);

  # usage 覆盖的合并逻辑只声明一份 (providerToml 同模式: 保留其余字段,
  # 保证 throw 源于被测字段)
  usageFails = o: renderFails { usage = baseArgs.usage // o; };
  # pricingOverride 单模型覆盖 (attr 键合并)
  overrideFails =
    model: o:
    usageFails {
      pricingOverride = baseArgs.usage.pricingOverride // {
        ${model} = o;
      };
    };

  assertions = [
    {
      name = "结构 round-trip: 3 个 provider (direct/router/pool), 字段与上游 serde 吻合";
      ok =
        builtins.length parsed.providers == 3
        && byId.b-upstream.kind == "direct"
        && byId.a-router.kind == "router"
        && byId.c-pool.kind == "pool";
    }
    {
      # multi-endpoint round-trip: [[providers.endpoints]] 段 (internally-tagged
      # 平铺, 非 providers.direct.endpoints), 键名 protocol/base_url/common_uri
      # 与上游 Endpoint serde 吻合; 声明序保持 (数组序 = fallback 序).
      name = "multi-endpoint: 双端点 round-trip — 段嵌套/键名/声明序与上游 serde 吻合";
      ok =
        let
          eps = byId.b-upstream.endpoints;
        in
        builtins.length eps == 2
        && (builtins.elemAt eps 0).protocol == "openai"
        && (builtins.elemAt eps 0).base_url == "https://open.example.com/v4"
        && !((builtins.elemAt eps 0) ? common_uri) # 省略 = serde None (未探测)
        && (builtins.elemAt eps 1).protocol == "anthropic"
        && (builtins.elemAt eps 1).base_url == "https://open.example.com/anthropic"
        && (builtins.elemAt eps 1).common_uri == ""; # 显式 "" ≠ None, 必须渲染
    }
    {
      # D1 直接切: 旧 provider 级 protocol/base_url/common_uri 键不再存在
      # (字段已移入 endpoints); 若渲染残留旧键, 新 schema 的上游加载审计会 WARN.
      name = "multi-endpoint: direct 顶层无 protocol/base_url/common_uri 键 (D1 直接切)";
      ok =
        !(byId.b-upstream ? protocol) && !(byId.b-upstream ? base_url) && !(byId.b-upstream ? common_uri);
    }
    {
      # multi-endpoint TOML 目标形态 (特性设计 §5.2) 的逐字节锁定 — T4 终验断言
      # 固化: 智谱双端点生成形态必须逐字段一致 (段头形态 / 键名 / 段序: provider
      # 键值块在前, endpoints 段块在后). schema 权威 = src/provider.rs 的
      # DirectProvider/Endpoint serde (round-trip 测试
      # toml_multi_endpoint_roundtrip_preserves_order_and_common_uri 同源锁定).
      # 假绿收口锚点: serde schema 切换而 nix 侧仍渲染旧形态时, 本断言红.
      name = "multi-endpoint: 智谱双端点生成形态与 §5.2 目标形态逐字节一致";
      ok =
        let
          t = render {
            inherit lib;
            host = "127.0.0.1";
            port = 18787;
            providers.zhipu = {
              kind = "direct";
              endpoints = [
                {
                  protocol = "openai";
                  baseUrl = "https://open.bigmodel.cn/api/paas/v4";
                }
                {
                  protocol = "anthropic";
                  baseUrl = "https://open.bigmodel.cn/api/anthropic";
                }
              ];
              apiKey = "sk-...";
            };
          };
          expected = lib.concatStringsSep "\n" [
            "[[providers]]"
            ''id = "zhipu"''
            "# kind: provider 构造判别 (direct=直连上游 / router=虚拟路由 / pool=套餐池), sum type 必填."
            ''kind = "direct"''
            ''api_key = "sk-..."''
            "enabled = true"
            ""
            "[[providers.endpoints]]"
            ''protocol = "openai"''
            ''base_url = "https://open.bigmodel.cn/api/paas/v4"''
            ""
            "[[providers.endpoints]]"
            ''protocol = "anthropic"''
            ''base_url = "https://open.bigmodel.cn/api/anthropic"''
          ];
        in
        lib.hasInfix expected t;
    }
    {
      # pool 字段 round-trip: members 数组 + cooldown_secs + exhaust 段三字段
      # 全量渲染 (空数组 = 显式关闭, 由 fail-fast 用例覆盖渲染形态).
      name = "pool: members/exhaust/cooldown_secs round-trip 与上游 serde 吻合";
      ok =
        byId.c-pool.members == [ "b-upstream" ]
        && byId.c-pool.cooldown_secs == 120
        && byId.c-pool.exhaust.statuses == [ 429 ]
        && byId.c-pool.exhaust.codes == [ "1308" ]
        && byId.c-pool.exhaust.headers == [ "anthropic-ratelimit-unified-5h-status=blocked" ];
    }
    {
      name = "pool: 省略 exhaust 段与 cooldownSecs → 不渲染 (上游 serde default = 内置表/60)";
      ok =
        let
          t = providerToml "c-pool" {
            exhaust = null;
            cooldownSecs = null;
          };
          p = (builtins.fromTOML t).providers;
          pool = builtins.elemAt p 2;
        in
        !(pool ? exhaust) && !(pool ? cooldown_secs);
    }
    {
      # v2 池调度 round-trip: policy 标量 + telemetry/keep_alive 段 + 峰时
      # 规避嵌套段. nix 侧 enable → toml enabled 的命名映射在 render 层完成
      # (惯例同顶层 provider/auth 的 enable 选项).
      name = "pool v2: policy/telemetry/keep_alive/peak_avoidance round-trip";
      ok =
        byId.c-pool.policy == "fefo"
        && byId.c-pool.telemetry.enabled == true
        && byId.c-pool.telemetry.interval_secs == 120
        && byId.c-pool.telemetry.endpoint == "https://api.z.ai/api/monitor/usage/quota/limit"
        && byId.c-pool.keep_alive.enabled == true
        && byId.c-pool.keep_alive.model == "glm-4.5-flash"
        && byId.c-pool.keep_alive.max_tokens == 2
        && byId.c-pool.keep_alive.delay_secs == 60
        && byId.c-pool.keep_alive.peak_avoidance.enabled == true
        &&
          byId.c-pool.keep_alive.peak_avoidance.days == [
            "mon"
            "tue"
          ]
        && byId.c-pool.keep_alive.peak_avoidance.start_hour == 10
        && byId.c-pool.keep_alive.peak_avoidance.end_hour == 12;
    }
    {
      # v2 全省略 → 三段不渲染 (上游 serde default = 全关, 零行为变化).
      name = "pool v2: 省略 policy/telemetry/keepAlive → 不渲染任何 v2 段";
      ok =
        let
          t = providerToml "c-pool" {
            policy = null;
            telemetry = null;
            keepAlive = null;
          };
          pool = builtins.elemAt ((builtins.fromTOML t).providers) 2;
        in
        !(pool ? policy) && !(pool ? telemetry) && !(pool ? keep_alive);
    }
    {
      # v2 数据字段级省略: 只开 enable → interval_secs/endpoint 行省略
      # (上游字段级 default), 段渲染 (与 exhaust 字段级三态同构).
      name = "pool v2: telemetry 只开 enable → 数据字段省略行";
      ok =
        let
          t = providerToml "c-pool" {
            telemetry = {
              enable = true;
              intervalSecs = null;
              endpoint = null;
            };
          };
          tel = (builtins.elemAt ((builtins.fromTOML t).providers) 2).telemetry;
        in
        tel.enabled == true && !(tel ? interval_secs) && !(tel ? endpoint);
    }
    {
      # v2 fail-fast: startHour >= endHour 对齐上游 validate.
      name = "pool v2: peakAvoidance startHour ≥ endHour → throw";
      ok = renderProviderFails "c-pool" {
        keepAlive = {
          enable = true;
          peakAvoidance = {
            enable = true;
            startHour = 18;
            endHour = 14;
          };
        };
      };
    }
    {
      # 字段级三态 (M1): 只配 statuses → codes/headers 行省略 (上游字段级
      # default = 内置表保留), statuses 显式渲染 — NixOS 路径与手写 toml
      # 的字段级替换语义同构.
      name = "pool: exhaust 字段级省略 — 只配 statuses, codes/headers 行不渲染";
      ok =
        let
          t = providerToml "c-pool" {
            exhaust = {
              statuses = [ 402 ];
              codes = null;
              headers = null;
            };
          };
          p = (builtins.fromTOML t).providers;
          e = (builtins.elemAt p 2).exhaust;
        in
        e.statuses == [ 402 ] && !(e ? codes) && !(e ? headers);
    }
    {
      # 字段级三态: [] = 显式关闭 (渲染空数组行, 与 null 省略行区分).
      name = "pool: exhaust 字段 [] = 显式关闭通道 (渲染空数组)";
      ok =
        let
          t = providerToml "c-pool" {
            exhaust = {
              statuses = [ ];
              codes = [ ];
              headers = [ ];
            };
          };
          p = (builtins.fromTOML t).providers;
          e = (builtins.elemAt p 2).exhaust;
        in
        e.statuses == [ ] && e.codes == [ ] && e.headers == [ ];
    }
    {
      name = "SEC-7: allowedDomains 默认不渲染 (空 = 拒绝所有域名, serde default 兜底)";
      ok = !(parsed.server ? allowed_domains);
    }
    {
      name = "SEC-7: allowedDomains 非空渲染且按字典序 (确定性)";
      ok =
        domainsParsed.server.allowed_domains == [
          "a.example.com"
          "z.lan"
        ];
    }
    {
      name = "privacy_scan: mode=batch 渲染 [privacy_scan] 段";
      ok = parsed.privacy_scan.mode == "batch";
    }
    {
      name = "privacy_scan 默认: 未传 privacyScan 时不渲染 [privacy_scan] 段 (serde default off 兜底)";
      ok =
        let
          t = builtins.fromTOML (render (builtins.removeAttrs baseArgs [ "privacyScan" ]));
        in
        !(t ? privacy_scan);
    }
    {
      name = "SEC-4: redactedHeaders 非空渲染且按字典序 (确定性, 原样不归一化)";
      ok =
        parsed.redact.redacted_headers == [
          "X-My-Service-Key"
          "z-vault-token"
        ];
    }
    {
      name = "auth: secureCookie=true 渲染 secure_cookie 行 ([auth] 段内)";
      ok = parsed.auth.secure_cookie == true;
    }
    {
      name = "SEC-4: 空白 redactedHeaders 条目 eval 期 throw (笔误 fail-fast)";
      ok = renderFails {
        redactedHeaders = [
          "x-ok"
          "  "
        ];
      };
    }
    {
      name = "redact 默认: 未传 redactedHeaders 时不渲染 [redact] 段";
      ok =
        let
          t = builtins.fromTOML (render (builtins.removeAttrs baseArgs [ "redactedHeaders" ]));
        in
        !(t ? redact);
    }
    {
      name = "auth 默认: secureCookie 缺省 (or false 回退) 时无 secure_cookie 键";
      ok =
        let
          a = builtins.removeAttrs baseArgs.auth [ "secureCookie" ];
          t = builtins.fromTOML (render (baseArgs // { auth = a; }));
        in
        t.auth.enabled == true && !(t.auth ? secure_cookie);
    }
    {
      # fromTOML 保留文档序 — 消费者 (上游 Rust serde) 看到的正是这个序
      name = "确定性: providers 按 id 字典序输出";
      ok =
        map (p: p.id) parsed.providers == [
          "a-router"
          "b-upstream"
          "c-pool"
        ];
    }
    {
      name = "路径直通: apiKeyFile 原样写入 (无 LoadCredential 派生)";
      ok = byId.b-upstream.api_key_file == "/run/secrets/llm__k_api_key";
    }
    {
      name = "apiKey 内联渲染 (非文件凭据形态)";
      ok =
        let
          t = providerToml "b-upstream" {
            apiKeyFile = null;
            apiKey = "inline-key";
          };
          p = (builtins.fromTOML t).providers;
        in
        (builtins.elemAt p 1).api_key == "inline-key" && !(builtins.elemAt p 1) ? api_key_file;
    }
    {
      name = "转义: 引号/反斜杠 round-trip 不损";
      ok = byId.b-upstream.name == ''Z "quoted" \\ backslash'';
    }
    {
      name = "路由省略字段: priority/upstream_model 行不生成 (serde None)";
      ok =
        (builtins.length byId.a-router.routes) == 2
        && (builtins.elemAt byId.a-router.routes 0).priority == 100
        && ((builtins.elemAt byId.a-router.routes 1).priority or null) == null
        && !((builtins.elemAt byId.a-router.routes 1) ? upstream_model);
    }
    {
      name = "路由显式 upstreamModel 渲染";
      ok =
        let
          t = providerToml "a-router" {
            routes = [
              {
                modelPattern = "gpt-*";
                target = "b-upstream";
                upstreamModel = "glm-4.7";
                priority = 10;
              }
            ];
          };
        in
        (builtins.elemAt (builtins.elemAt (builtins.fromTOML t).providers 0).routes 0).upstream_model
        == "glm-4.7";
    }
    {
      name = "secrets.entries: id/category 默认/strategy 默认/valueFile 直通";
      ok =
        (builtins.elemAt parsed.secrets.entries 0).id == "llm__k_api_key"
        && (builtins.elemAt parsed.secrets.entries 0).category == "apikey"
        # strategy 未显式设 → 恒显式渲染缺省值 "redact" (显式优于隐式)
        && (builtins.elemAt parsed.secrets.entries 0).strategy == "redact"
        && (builtins.elemAt parsed.secrets.entries 0).value_file == "/run/secrets/llm__k_api_key";
    }
    {
      name = "secrets.entries: strategy 显式 reject 透传";
      ok =
        let
          t = render (
            baseArgs
            // {
              secretsEntries = [
                {
                  id = "k";
                  valueFile = "/x";
                  strategy = "reject";
                }
              ];
            }
          );
        in
        (builtins.elemAt (builtins.fromTOML t).secrets.entries 0).strategy == "reject";
    }
    {
      # #410 枚举扩容的新值透传 (email/phone/username/monitor) — 拿 email + monitor
      # 代表性覆盖; 其余新值经同一透传路径, rust validate 启动期把关值域.
      name = "secrets.entries: category 显式 email + strategy 显式 monitor 透传";
      ok =
        let
          t = render (
            baseArgs
            // {
              secretsEntries = [
                {
                  id = "k";
                  valueFile = "/x";
                  category = "email";
                  strategy = "monitor";
                }
              ];
            }
          );
          e = builtins.elemAt (builtins.fromTOML t).secrets.entries 0;
        in
        e.category == "email" && e.strategy == "monitor";
    }
    {
      name = "auth 段: enabled + oidc 字段 + clientSecretFile 直通 + apiKeys keyFile";
      ok =
        parsed.auth.enabled == true
        && parsed.auth.oidc.client_id == "test-client"
        && parsed.auth.oidc.issuer_url == "https://idp.example.com/v1/"
        && parsed.auth.oidc.client_secret_file == "/run/secrets/idp_client_secret"
        && parsed.auth.oidc.redirect_url == "https://sg.example.com/oauth2/callback"
        && (builtins.elemAt parsed.auth.api_keys 0).label == "opencode"
        && (builtins.elemAt parsed.auth.api_keys 0).key_file == "/run/secrets/sdk_api_key";
    }
    {
      name = "auth: oidc 无 clientSecretFile (public client) → 不生成该行";
      ok =
        let
          t = render (
            baseArgs
            // {
              auth = baseArgs.auth // {
                oidc = builtins.removeAttrs baseArgs.auth.oidc [ "clientSecretFile" ];
              };
            }
          );
        in
        !(builtins.fromTOML t).auth.oidc ? client_secret_file;
    }
    {
      name = "auth: redirectUrl 省略 → 不生成该行 (上游由 host/port 派生)";
      ok =
        let
          t = render (
            baseArgs
            // {
              auth = baseArgs.auth // {
                oidc = builtins.removeAttrs baseArgs.auth.oidc [ "redirectUrl" ];
              };
            }
          );
        in
        !(builtins.fromTOML t).auth.oidc ? redirect_url;
    }
    {
      name = "auth: enable=false 仅配 apiKeys (上游无条件加载 key 池) → [auth] 段 enabled=false + keys 渲染";
      ok =
        let
          t = render (
            baseArgs
            // {
              auth = baseArgs.auth // {
                enabled = false;
              };
            }
          );
          p = (builtins.fromTOML t).auth;
        in
        p.enabled == false && (builtins.elemAt p.api_keys 0).label == "opencode";
    }
    {
      name = "apiKeys 内联 key 渲染";
      ok =
        let
          t = render (
            baseArgs
            // {
              auth = baseArgs.auth // {
                apiKeys = [
                  {
                    label = "ci";
                    key = "sg_x";
                  }
                ];
              };
            }
          );
        in
        (builtins.elemAt (builtins.fromTOML t).auth.api_keys 0).key == "sg_x";
    }
    {
      name = "server 段: host/port 生成, upstreamTimeouts 缺省 → 超时行不渲染 (serde default 兜底, 回归 #175 分档默认)";
      ok =
        parsed.server.port == 18787
        && parsed.server.host == "127.0.0.1"
        && !(parsed.server ? upstream_response_header_timeout_secs);
    }
    {
      name = "server 段: upstreamTimeouts 显式 → 四行全量渲染, snake_case round-trip 与上游 serde 吻合";
      ok =
        let
          t = render (
            baseArgs
            // {
              upstreamTimeouts = {
                connectTimeoutSecs = 10;
                responseHeaderTimeoutSecs = 90;
                nonstreamResponseHeaderTimeoutSecs = 600;
                streamIdleTimeoutSecs = 180;
              };
            }
          );
          s = (builtins.fromTOML t).server;
        in
        s.host == "127.0.0.1"
        && s.port == 18787
        && s.upstream_connect_timeout_secs == 10
        && s.upstream_response_header_timeout_secs == 90
        && s.upstream_nonstream_response_header_timeout_secs == 600
        && s.upstream_stream_idle_timeout_secs == 180;
    }
    {
      # 拆墙场景 (agent-service#130): 非流式整响应超时 3600 → 0 (无限), 慢判定权
      # 交消费方预算; 0 是合法值 (上游 serde 语义: 0 = None = reqwest 无限)
      name = "server 段: nonstream=0 拆墙形态 → 合法渲染 (0 = 无限)";
      ok =
        let
          t = render (
            baseArgs
            // {
              upstreamTimeouts = {
                connectTimeoutSecs = 15;
                responseHeaderTimeoutSecs = 3600;
                nonstreamResponseHeaderTimeoutSecs = 0;
                streamIdleTimeoutSecs = 3600;
              };
            }
          );
          s = (builtins.fromTOML t).server;
        in
        s.upstream_nonstream_response_header_timeout_secs == 0;
    }
    {
      name = "头部注释: Auto-generated 标记存在";
      ok = lib.hasInfix "# Auto-generated by services.secret-guard structured options" toml;
    }
    {
      name = "布局: 文件单换行结尾";
      ok = lib.hasSuffix "\n" toml && !lib.hasSuffix "\n\n" toml;
    }
    {
      name = "secretsEntries 空 → 不渲染 [[secrets.entries]] 段";
      ok =
        let
          t = render (baseArgs // { secretsEntries = [ ]; });
        in
        !lib.hasInfix "secrets.entries" t;
    }
    {
      name = "auth=null → 不渲染 [auth] 段";
      ok =
        let
          t = render (baseArgs // { auth = null; });
        in
        !lib.hasInfix "[auth]" t;
    }

    # ── usage: 定价覆盖 (UsageConfig) ───────────────────────────────────
    {
      name = "usage 段: 标量四字段 round-trip 与上游 serde 吻合";
      ok =
        parsed.usage.enabled == true
        && parsed.usage.retention_days == 30
        && parsed.usage.pricing_url == "https://models.dev/api.json"
        && parsed.usage.pricing_refresh_secs == 3600;
    }
    {
      # fromTOML 后 attrNames 恒字典序 (attrset 无序), 文档序只有原始串可观测 —
      # splitString (字面量子串, 非正则) head 长度 = 段头首现位置 (未找到时 head
      # 为整串, 长度=全长, 比较为 false, 兜底安全)
      name = "usage: pricingOverride 键字典序输出 (确定性)";
      ok =
        let
          pos = s: builtins.stringLength (builtins.head (lib.splitString s toml));
        in
        pos ''[usage.pricing_override."glm-5.3"]'' < pos ''[usage.pricing_override."zhipuai/glm-5.3"]'';
    }
    {
      name = "usage: 含 '/' 键 quoted-key round-trip 不损";
      ok =
        let
          o = parsed.usage.pricing_override."zhipuai/glm-5.3";
        in
        o.input == 1.4 && o.output == 4.4 && o.cache_read == 0.26 && o.cache_write == 0.0;
    }
    {
      name = "usage: cacheRead/cacheWrite 省略 → 不生成行 (serde None, 上游回退)";
      ok =
        !(parsed.usage.pricing_override."glm-5.3" ? cache_read)
        && !(parsed.usage.pricing_override."glm-5.3" ? cache_write);
    }
    {
      name = "usage: enable=false + 空覆盖 → [usage] enabled=false 正常渲染 (显式关闭采集)";
      ok =
        let
          t = render (
            baseArgs
            // {
              usage = baseArgs.usage // {
                enable = false;
                pricingOverride = { };
              };
            }
          );
          p = (builtins.fromTOML t).usage;
        in
        p.enabled == false && !(p ? pricing_override);
    }
    {
      # "0." 同时匹配 "0.0" (官方 Nix) 与 "0.000000" (Lix 定点表示), 排除裸 int "0";
      # 跨实现锁定 fmtFloat 的 float 形态保证
      name = "usage: 整数值渲染为 float 形态 (cache_write=0 → 0.x)";
      ok = lib.hasInfix "cache_write = 0." toml;
    }
    {
      # 汇率换算形态 (CNY 刊例 ÷ 汇率常量): 双精度除法结果 >6 位有效数字,
      # 序列化必然舍入但属表示属性而非语义改值, 守卫须放行 (混合容差:
      # 绝对项 5e-7 = 定点 6 位小数舍入半宽 / 相对项覆盖有效数字形态,
      # 两种 Nix 实现的舍入差异都远在容差内). 大小两档价格都验 — 小价格
      # (CNY ¥0.1 档 ÷ 6.78 ≈ $0.0147) 是纯相对容差会误拦的值域 (守卫曾因此
      # 过严), 绝对项正是为其引入.
      name = "usage: 长小数价格 (汇率换算形态) 放行 — 表示舍入非语义改值";
      ok = renderOk {
        usage = baseArgs.usage // {
          pricingOverride = baseArgs.usage.pricingOverride // {
            "glm-5.3" = {
              input = 8.0 / 6.78;
              output = 28.0 / 6.78;
              cacheRead = 2.0 / 6.78;
            };
            "glm-5.3-flash" = {
              input = 0.1 / 6.78;
              output = 2.8 / 6.78;
              cacheRead = 0.23 / 6.78;
            };
          };
        };
      };
    }
    {
      name = "usage=null → 不渲染 [usage] 段 (全默认走 serde default)";
      ok =
        let
          t = render (baseArgs // { usage = null; });
        in
        !lib.hasInfix "[usage]" t;
    }

    # ── fail-fast: multi-endpoint (direct) ──────────────────────────────
    {
      name = "fail-fast: direct 缺/空 endpoints → throw (上游 validate: at least one endpoint)";
      ok = renderProviderFails "b-upstream" { endpoints = [ ]; };
    }
    {
      name = "fail-fast: endpoint baseUrl 空 → throw";
      ok = renderProviderFails "b-upstream" {
        endpoints = [
          {
            protocol = "openai";
            baseUrl = "";
          }
        ];
      };
    }
    {
      name = "fail-fast: endpoint baseUrl 非 http(s) → throw (对齐上游 validate_base_url)";
      ok = renderProviderFails "b-upstream" {
        endpoints = [
          {
            protocol = "openai";
            baseUrl = "ftp://x";
          }
        ];
      };
    }
    {
      name = "fail-fast: endpoint baseUrl 尾带 / → throw (对齐上游 validate_base_url)";
      ok = renderProviderFails "b-upstream" {
        endpoints = [
          {
            protocol = "openai";
            baseUrl = "https://x/";
          }
        ];
      };
    }
    {
      name = "fail-fast: endpoints 内 protocol 重复 → throw (上游 validate: 每协议至多一条)";
      ok = renderProviderFails "b-upstream" {
        endpoints = [
          {
            protocol = "openai";
            baseUrl = "https://a.example.com";
          }
          {
            protocol = "openai";
            baseUrl = "https://b.example.com";
          }
        ];
      };
    }
    {
      name = "fail-fast: commonUri 值域 — 无 / 前缀 → throw (对齐上游 Endpoint validate)";
      ok = renderProviderFails "b-upstream" {
        endpoints = [
          {
            protocol = "openai";
            baseUrl = "https://x";
            commonUri = "v1";
          }
        ];
      };
    }
    {
      name = "fail-fast: commonUri 值域 — 尾 / → throw";
      ok = renderProviderFails "b-upstream" {
        endpoints = [
          {
            protocol = "openai";
            baseUrl = "https://x";
            commonUri = "/v1/";
          }
        ];
      };
    }
    {
      name = "fail-fast: commonUri 值域 — 含 ? → throw";
      ok = renderProviderFails "b-upstream" {
        endpoints = [
          {
            protocol = "openai";
            baseUrl = "https://x";
            commonUri = "/v1?q";
          }
        ];
      };
    }
    {
      name = "fail-fast: commonUri 值域 — 超 64 字符 → throw";
      ok = renderProviderFails "b-upstream" {
        endpoints = [
          {
            protocol = "openai";
            baseUrl = "https://x";
            commonUri = "/" + builtins.concatStringsSep "" (lib.genList (_: "a") 64);
          }
        ];
      };
    }
    {
      name = "multi-endpoint: commonUri = \"/v1\" 渲染 common_uri 行 (裸根布局形态)";
      ok =
        let
          t = providerToml "b-upstream" {
            endpoints = [
              {
                protocol = "openai";
                baseUrl = "https://open.example.com";
                commonUri = "/v1";
              }
            ];
          };
          eps = (builtins.elemAt (builtins.fromTOML t).providers 1).endpoints;
        in
        (builtins.elemAt eps 0).common_uri == "/v1";
    }
    {
      # 正向边界 (对齐上游 validate_common_uri_accepts_legal_forms): 恰 64 字符
      # 合法 — 与上方 "超 64 字符 → throw" 负向用例夹住边界.
      name = "multi-endpoint: commonUri 恰 64 字符合法 (边界, 对齐上游 legal_forms)";
      ok =
        let
          t = providerToml "b-upstream" {
            endpoints = [
              {
                protocol = "openai";
                baseUrl = "https://x";
                commonUri = "/" + builtins.concatStringsSep "" (lib.genList (_: "a") 63);
              }
            ];
          };
          eps = (builtins.elemAt (builtins.fromTOML t).providers 1).endpoints;
        in
        builtins.stringLength (builtins.elemAt eps 0).common_uri == 64;
    }
    {
      name = "fail-fast: direct 旧单端点字段残留 (protocol) → throw 指路 endpoints (D1 直接切)";
      ok = renderProviderFails "b-upstream" { protocol = "openai"; };
    }
    {
      name = "fail-fast: direct 旧单端点字段残留 (baseUrl) → throw 指路 endpoints (D1 直接切)";
      ok = renderProviderFails "b-upstream" { baseUrl = "https://x"; };
    }
    {
      name = "fail-fast: direct 带路由分支专属 routes → throw";
      ok = renderProviderFails "b-upstream" {
        routes = [
          {
            modelPattern = "*";
            target = "x";
          }
        ];
      };
    }
    {
      name = "fail-fast: direct 同设 apiKeyFile/apiKey (互斥) → throw";
      ok = renderProviderFails "b-upstream" { apiKey = "k"; };
    }
    {
      name = "fail-fast: apiKeyFile 相对路径 → throw (上游三种 *_file 解析基各异, 统一要求绝对路径)";
      ok = renderProviderFails "b-upstream" { apiKeyFile = "secrets/api-key"; };
    }
    {
      name = "fail-fast: router 空 routes → throw";
      ok = renderProviderFails "a-router" { routes = [ ]; };
    }
    {
      name = "fail-fast: router 旧单端点字段残留 (protocol/baseUrl) → throw (D1, 任一 kind 均拦)";
      ok = renderProviderFails "a-router" {
        protocol = "openai";
        baseUrl = "https://x";
      };
    }
    {
      name = "fail-fast: router 带 direct 分支专属 endpoints → throw";
      ok = renderProviderFails "a-router" {
        endpoints = [
          {
            protocol = "openai";
            baseUrl = "https://x";
          }
        ];
      };
    }
    {
      name = "fail-fast: router 带 direct 分支专属 apiKeyFile → throw";
      ok = renderProviderFails "a-router" { apiKeyFile = "/run/secrets/x"; };
    }
    {
      name = "fail-fast: router 带 direct 分支专属 apiKey → throw";
      ok = renderProviderFails "a-router" { apiKey = "k"; };
    }
    {
      name = "fail-fast: kind 非法 → throw";
      ok = renderProviderFails "a-router" { kind = "virtual"; };
    }
    {
      name = "fail-fast: tomlComment 多行 → throw";
      ok = renderProviderFails "a-router" { tomlComment = [ "line1\nline2" ]; };
    }
    {
      name = "fail-fast: route modelPattern 空 → throw";
      ok = renderProviderFails "a-router" {
        routes = [
          {
            modelPattern = "";
            target = "b-upstream";
            priority = 1;
          }
        ];
      };
    }
    {
      name = "fail-fast: provider id 非法 (含空格) → throw";
      ok = fails (
        render (
          baseArgs
          // {
            providers = baseArgs.providers // {
              "bad id" = baseArgs.providers.b-upstream;
            };
          }
        )
      );
    }
    {
      name = "fail-fast: secrets id 非法 → throw";
      ok = renderFails {
        secretsEntries = [
          {
            id = "bad id";
            valueFile = "/x";
          }
        ];
      };
    }
    {
      name = "fail-fast: secrets 缺 valueFile → throw";
      ok = renderFails { secretsEntries = [ { id = "k"; } ]; };
    }

    # ── fail-fast: auth ────────────────────────────────────────────────
    {
      name = "fail-fast: auth 启用但 oidc=null → throw";
      ok = renderFails {
        auth = {
          enabled = true;
          oidc = null;
          apiKeys = [ ];
        };
      };
    }
    {
      name = "fail-fast: apiKeys 同设 key/keyFile → throw";
      ok = renderFails {
        auth = baseArgs.auth // {
          apiKeys = [
            {
              label = "x";
              key = "k";
              keyFile = "/f";
            }
          ];
        };
      };
    }
    {
      name = "fail-fast: apiKeys 全无 key/keyFile → throw";
      ok = renderFails {
        auth = baseArgs.auth // {
          apiKeys = [ { label = "x"; } ];
        };
      };
    }
    {
      name = "fail-fast: redirectUrl 形状非法 (path 不对) → throw";
      ok = renderFails {
        auth = baseArgs.auth // {
          oidc = baseArgs.auth.oidc // {
            redirectUrl = "https://sg.example.com/wrong/path";
          };
        };
      };
    }
    {
      name = "fail-fast: apiKeys label 重复 → throw (上游无条件校验, 启动即拒绝)";
      ok = renderFails {
        auth = baseArgs.auth // {
          apiKeys = [
            {
              label = "x";
              key = "k1";
            }
            {
              label = "x";
              key = "k2";
            }
          ];
        };
      };
    }
    {
      # 故意加严 pin (见 renderOidc 注释): 上游仅在 enabled 时校验, eval 期一律拦
      name = "fail-fast(加严): enabled=false + 空 issuerUrl → 仍 throw";
      ok = renderFails {
        auth = {
          enabled = false;
          oidc = {
            issuerUrl = "";
            clientId = "c";
          };
          apiKeys = [ ];
        };
      };
    }
    {
      name = "fail-fast: secrets.entries id 重复 → throw (上游 first-wins 静默, 这里加严)";
      ok = renderFails {
        secretsEntries = [
          {
            id = "k";
            valueFile = "/a";
          }
          {
            id = "k";
            valueFile = "/b";
          }
        ];
      };
    }

    # ── fail-fast: usage ───────────────────────────────────────────────
    {
      name = "fail-fast: pricingOverride 键为空串 → throw";
      ok = overrideFails "" {
        input = 1.0;
        output = 2.0;
      };
    }
    {
      name = "fail-fast: pricingOverride 键带前后空格 → throw (精确匹配下永不生效)";
      ok = overrideFails " glm-5.3" {
        input = 1.0;
        output = 2.0;
      };
    }
    {
      name = "fail-fast: pricingOverride 负 input 价 → throw";
      ok = overrideFails "glm-5.3" {
        input = -1.4;
        output = 4.4;
      };
    }
    {
      name = "fail-fast: pricingOverride 负 output 价 → throw";
      ok = overrideFails "glm-5.3" {
        input = 1.4;
        output = -4.4;
      };
    }
    {
      name = "fail-fast: pricingOverride 负 cacheRead 价 → throw";
      ok = overrideFails "glm-5.3" {
        input = 1.4;
        output = 4.4;
        cacheRead = -0.1;
      };
    }
    {
      name = "fail-fast: pricingOverride 负 cacheWrite 价 → throw";
      ok = overrideFails "glm-5.3" {
        input = 1.4;
        output = 4.4;
        cacheWrite = -0.01;
      };
    }
    {
      name = "fail-fast: usage.enable=false 仍配 pricingOverride → throw (死配置)";
      ok = usageFails { enable = false; };
    }
    {
      name = "fail-fast: pricingUrl 空串 → throw";
      ok = usageFails { pricingUrl = ""; };
    }
    {
      name = "fail-fast: pricingUrl 非 http(s) → throw (加严对齐 baseUrl 前缀检查)";
      ok = usageFails { pricingUrl = "ftp://models.local/api.json"; };
    }

    # ── fail-fast: 跨 provider 图校验 ──────────────────────────────────
    {
      name = "fail-fast: route target 不存在 → throw";
      ok = renderProviderFails "a-router" {
        routes = [
          {
            modelPattern = "*";
            target = "ghost";
            priority = 1;
          }
        ];
      };
    }
    {
      name = "fail-fast: 禁用路由 target 不存在 → 仍 throw (声明式配置悬空即错误)";
      ok = renderProviderFails "a-router" {
        routes = [
          {
            modelPattern = "*";
            target = "ghost";
          }
        ];
      };
    }
    {
      name = "fail-fast: 两 provider 路由成环 → throw";
      ok = renderFails {
        providers = {
          r1 = {
            kind = "router";
            routes = [
              {
                modelPattern = "*";
                target = "r2";
                priority = 1;
              }
            ];
          };
          r2 = {
            kind = "router";
            routes = [
              {
                modelPattern = "*";
                target = "r1";
                priority = 1;
              }
            ];
          };
        };
      };
    }
    {
      name = "fail-fast: 路由自环 → throw";
      ok = renderFails {
        providers.self = {
          kind = "router";
          routes = [
            {
              modelPattern = "*";
              target = "self";
              priority = 1;
            }
          ];
        };
      };
    }
    {
      name = "ok: 禁用自环路由不报环 (priority=null 不构成边, 对齐上游 would_cycle)";
      ok = renderOk {
        providers.self = {
          kind = "router";
          routes = [
            {
              modelPattern = "*";
              target = "self";
            }
          ];
        };
      };
    }
    {
      name = "ok: 链式路由 (router → router → direct) 合法";
      ok = renderOk {
        providers = {
          r1 = {
            kind = "router";
            routes = [
              {
                modelPattern = "*";
                target = "a-router";
                priority = 1;
              }
            ];
          };
          a-router = baseArgs.providers.a-router;
          b-upstream = baseArgs.providers.b-upstream;
        };
      };
    }

    # ── pool: fail-fast + 图校验 ───────────────────────────────────────
    {
      name = "fail-fast: pool members 为空 → throw (上游 validate 拒绝)";
      ok = renderProviderFails "c-pool" { members = [ ]; };
    }
    {
      name = "fail-fast: pool member id 非法 → throw";
      ok = renderProviderFails "c-pool" { members = [ "has space" ]; };
    }
    {
      name = "fail-fast: pool member 不存在 → throw (悬空即错误, 与 route target 同型)";
      ok = renderProviderFails "c-pool" { members = [ "ghost" ]; };
    }
    {
      name = "fail-fast: pool 旧单端点字段残留 (baseUrl) → throw (D1, 任一 kind 均拦)";
      ok = renderProviderFails "c-pool" { baseUrl = "https://x"; };
    }
    {
      name = "fail-fast: pool 带 direct 分支专属 endpoints → throw";
      ok = renderProviderFails "c-pool" {
        endpoints = [
          {
            protocol = "openai";
            baseUrl = "https://x";
          }
        ];
      };
    }
    {
      name = "fail-fast: pool 带 router 分支专属 routes → throw";
      ok = renderProviderFails "c-pool" {
        routes = [
          {
            modelPattern = "*";
            target = "b-upstream";
          }
        ];
      };
    }
    {
      name = "fail-fast: pool 自环 (member 含自身 id) → throw (环检测含 pool 边)";
      ok = renderFails {
        providers.self-loop = {
          kind = "pool";
          members = [ "self-loop" ];
        };
      };
    }
    {
      name = "fail-fast: router → pool → router 闭环 → throw (pool 边构成环)";
      ok = renderFails {
        providers = {
          r1 = {
            kind = "router";
            routes = [
              {
                modelPattern = "*";
                target = "pl";
                priority = 1;
              }
            ];
          };
          pl = {
            kind = "pool";
            members = [ "r1" ];
          };
        };
      };
    }
    {
      name = "ok: pool → router → direct 链合法 (嵌套组合)";
      ok = renderOk {
        providers = {
          pl = {
            kind = "pool";
            members = [ "a-router" ];
          };
          a-router = baseArgs.providers.a-router;
          b-upstream = baseArgs.providers.b-upstream;
        };
      };
    }
  ];

  failed = builtins.filter (a: !a.ok) assertions;

  testRunner = pkgs.runCommand "secret-guard-render-tests" { } ''
    ${lib.concatMapStrings (a: ''
      echo "[sg-render-test] ${a.name}: ${if a.ok then "PASS" else "FAIL"}" >&2
    '') assertions}

    ${
      if failed == [ ] then
        ''
          echo "[sg-render-test] 全部 ${toString (builtins.length assertions)} 项断言通过" >&2
        ''
      else
        ''
          echo "[sg-render-test] ${toString (builtins.length failed)} 项断言失败, 详情见上" >&2
          exit 1
        ''
    }

    touch $out
  '';
in
{
  inherit testRunner assertions;
}
