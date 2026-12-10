# SEC-06｜身份与机密｜认证协议与令牌风控：OAuth 2.1/OIDC、JWT 无状态吊销悖论、JWKS 缓存击穿与 FIDO2 硬件鉴权

> 🎯 **这篇文档解决什么问题**：TLS 证书与 KMS 底座就绪后，身份层立刻面临安全与可用性的拉锯——前端误拿 OIDC `id_token` 调后端 API 引发跨应用越权，无状态 JWT 签出 `1 h` 后员工离职或终端失陷却无法撤回，改回逐请求查库又压垮身份提供商（IdP），攻击者伪造随机 `kid` 头部即可借网关之手把 `/.well-known/jwks.json` 打成 DDoS，而 6 位动态码与手机推送在实时反向代理钓鱼（AiTM）和疲劳轰炸下接连失守。本文拆解 OAuth 2.1/OIDC 边界、短周期 JWT 与单次刷新族算术、JWKS 三级防击穿状态机与 FIDO2 源绑定机制。
>
> 使用方式：评审统一登录或 API 网关验签先读「导读」与第 1–3 章；推进防钓鱼 MFA 改造或复盘身份失陷看第 4–5 章；值班排障或上线验收直接核对第 6 章的 12 条量化 Runbook。

## 导读 · 先给结论

身份认证系统的线上事故极少源于椭圆曲线签名被数学攻破，常见的失守点集中在边界混用、状态悖论、缓存击穿与人机交互失守四个工程断层：

1. **OAuth 2.1 管授权委托，OIDC 管身份断言，两类令牌不应混用**：OAuth 2.1 废除隐式流与明文密码流（ROPC），全量启用 PKCE `S256`（`256-bit` 随机 `code_verifier`）[[1]](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1) [[3]](https://datatracker.ietf.org/doc/html/rfc7636)。`id_token` 受众（`aud`）为客户端 `client_id`；资源服务 API 只能接受符合 RFC 9068（`typ: at+jwt`）且 `aud` 精确命中自身服务 URI 的 `access_token` [[4]](https://openid.net/specs/openid-connect-core-1_0.html) [[5]](https://datatracker.ietf.org/doc/html/rfc9068)。
2. **无状态 JWT 用可控暴露窗口换取控制面百倍降载**：按 `tools/arith.py jwt_window` 复算，在 `300,000` 活跃用户、`150,000 QPS` 流量与 `200` 个验签节点下，`300 s`（`5 min`）TTL 将平均失控暴露压至 `150.0 s`，同时把 IdP 负载压到 `1000.33 QPS`（较逐请求 Introspection 降载 `150.0x`）；配合有状态 Refresh Token 单次轮换与 `family_id` 追踪，旧令牌重放 `1 次` 即整族吊销 [[6]](https://datatracker.ietf.org/doc/html/rfc9700) [[10]](https://datatracker.ietf.org/doc/html/rfc8725)。
3. **「遇未知 `kid` 即回源拉 JWKS」是控制面放大器**：无保护回源会让 `5,000 QPS` 随机 `kid` 请求直接冲击 IdP。生产验签器需组合同进程 `Singleflight`、未知 `kid` 冷却窗（单机 `≤ 1 次 / 60 s`，将 `200` 节点集群回源峰值锁在 `3.33 QPS`）与 `stale-if-error`（`24 h`）兜底 [[9]](https://datatracker.ietf.org/doc/html/rfc7517) [[16]](https://datatracker.ietf.org/doc/html/rfc5861)。
4. **短信、TOTP 与普通 Push 防不住实时反向代理钓鱼，特权身份应采用源绑定 FIDO2**：AiTM 代理可在 `< 200 ms` 内透传口令与 `30 s` 窗口的 `6 位`动态码并截留会话 Cookie；WebAuthn / FIDO2 由浏览器内核将真实 `origin` 签入 `clientDataJSON` 并经硬件私钥做 `ES256` 签名，从协议层阻断跨域中继 [[17]](https://www.w3.org/TR/webauthn-3/) [[19]](https://pages.nist.gov/800-63-4/sp800-63b.html)。

---

## 第 1 章 · OAuth 2.1 与 OIDC 协议边界：PKCE 强制化与受众混淆漏洞

把 OAuth 2.0 当作身份认证协议直接上线，是企业单点登录（SSO）中常见的越权根源。RFC 6749 定义的 OAuth 2.0 本质是一套授权委托框架——它只回答「资源拥有者允许客户端代为访问哪些 API 范围（`scope`）」，从未标准化「当前坐在浏览器前的人是谁」，更未规定 `access_token` 的内部编码格式 [[2]](https://datatracker.ietf.org/doc/html/rfc6749)。直到 2014 年 OpenID Connect（OIDC）Core 1.0 在 OAuth 2.0 之上增补了结构化身份断言 `id_token`、用户信息端点 `/userinfo` 与标准声明集（`iss`、`sub`、`aud`、`iat`、`exp`、`nonce`），现代联邦认证才补齐拼图 [[4]](https://openid.net/specs/openid-connect-core-1_0.html)。

### 1.1 OAuth 2.1 砍掉了什么，为什么 PKCE S256 必须全量强制

早期单页应用（SPA）广泛采用 OAuth 2.0 隐式流（`response_type=token`），通过 HTTP `302` 重定向将 `access_token` 拼在回调 URL `#fragment` 中返回前端。这条路径存在三大硬伤：裸令牌暴露在浏览器历史记录与全局脚本上下文，任意 DOM XSS 即可窃取；返回路径缺乏客户端鉴别，易遭令牌注入；且无法安全下发 `refresh_token`。

IETF OAuth 2.1 整合 RFC 7636（PKCE）与 RFC 9700，做了三刀裁剪 [[1]](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1) [[6]](https://datatracker.ietf.org/doc/html/rfc9700)：

- **废除隐式流与密码流（ROPC）**：严禁客户端接触明文口令，严禁在重定向参数中返回 `access_token`。
- **回调 `redirect_uri` 字节级精确匹配**：取缔通配符与前缀匹配，阻断同域开放重定向窃取授权码 `code`。
- **客户端默认强制 PKCE、明确禁用 `plain`**：既防移动端自定义 URI Scheme 劫持，也阻断服务端客户端的跨站授权码注入；唯一例外是机密客户端且授权服务器有把握其正确实现 OIDC `nonce`，此时仍推荐使用 PKCE [[3]](https://datatracker.ietf.org/doc/html/rfc7636) [[6]](https://datatracker.ietf.org/doc/html/rfc9700)。

客户端发起登录前先从 CSPRNG（见 [SEC-01](./01-crypto-primitives-pitfalls.md)）抽取 `32 B`（`256-bit` 熵）随机字节，经 Base64url 无填充编码为 43 字符 `code_verifier`，再单向计算摘要：

$$
\text{code\_challenge} = \text{BASE64URL\_NOPAD}\bigl(\text{SHA-256}(\text{ASCII}(\text{code\_verifier}))\bigr)
$$

首跳 `/authorize` 仅传公开的 `code_challenge` 与 `S256`（禁用 `plain`）。IdP 认证通过后签发严格单次有效、TTL `60 s` 的 `code` 并绑定该摘要；即便 `code` 在回调链路被截获，攻击者因无法逆推 `SHA-256` 还原 `code_verifier`，在 `/token` 兑换时必被拒止 [[3]](https://datatracker.ietf.org/doc/html/rfc7636)。

![PKCE S256 与受众隔离阻断授权码截获和令牌混用](assets/06-authn-oidc-token/fig-01.svg)

下面用一段可直接验证的命令序列还原 PKCE `S256` 参数构造与 `/token` 校验契约：

```bash
# 1. 从操作系统 CSPRNG 生成 32 B (256-bit) 随机熵并编码为 43 字符 code_verifier
VERIFIER=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')

# 2. 计算 SHA-256 摘要并做无填充 Base64url 编码，产出 S256 code_challenge
CHALLENGE=$(printf '%s' "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
printf "verifier (%d chars):  %s\nchallenge (%d chars): %s\n" "${#VERIFIER}" "$VERIFIER" "${#CHALLENGE}" "$CHALLENGE"

# 3. 后端向 IdP /token 端点提交单次 code（TTL 60 s）与原始 code_verifier 换取双令牌
curl -fsS -X POST "https://idp.example.com/oauth2/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "client_id=console-web" \
  --data-urlencode "redirect_uri=https://console.example.com/callback" \
  --data-urlencode "code=${AUTH_CODE}" \
  --data-urlencode "code_verifier=${VERIFIER}"
```

### 1.2 OIDC `id_token` 与 OAuth `access_token` 的受众混淆（Audience Confusion）

客户端从 `/token` 同时拿到 `id_token`（TTL `5–15 min`）、`access_token`（`300 s`）与 `refresh_token`（桌面 `8–24 h`，移动端 `7–30 d`）时，高频反模式是：前端直接把 `id_token` 塞进 `Authorization: Bearer` 调后端微服务，而 API 网关只验 IdP 签名与 `iss`，漏验 `aud` 与 `typ`。

假设同一企业 IdP（`iss = https://idp.example.com`）下有低安全等级餐饮小程序 `lunch-app` 与生产发布 API `https://deploy-api.example.com`。员工登录 `lunch-app` 获签 `id_token`：

```json
{
  "iss": "https://idp.example.com",
  "sub": "u-894102",
  "aud": "lunch-app",
  "nonce": "n-0S6_WzA2Mj",
  "iat": 1764760000,
  "exp": 1764760300
}
```

若 `deploy-api` 只检查签名合法与未过期，攻陷 `lunch-app` 的攻击者即可拿这枚受众为 `lunch-app` 的 `id_token` 冒充员工 `u-894102` 操作生产发布——即受众混淆（Confused Deputy）漏洞 [[5]](https://datatracker.ietf.org/doc/html/rfc9068) [[6]](https://datatracker.ietf.org/doc/html/rfc9700)。需实施三道隔离（前两道出自 RFC 9068 [[5]](https://datatracker.ietf.org/doc/html/rfc9068)，第三道是 OAuth 2.1 草案 §9.1 推荐的 BFF 模式 [[1]](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1)）：

1. **显式类型化（Explicit Typing）**：JWT `access_token` Header 强制写 `"typ": "at+jwt"`（`id_token` 保持 `"typ": "JWT"`），资源服务在验签前断言 `typ == "at+jwt"`，失配直返 HTTP `401`。
2. **受众 `aud` 精确命中服务 URI**：通过 `resource=https://deploy-api.example.com` 签发专属令牌，资源服务拒收 `aud` 为 `client_id` 的令牌。
3. **BFF 收敛浏览器落盘面**：高敏控制台由服务端 BFF 托管三枚令牌，向浏览器仅下发 `HttpOnly; Secure; SameSite=Strict`、带 `__Host-Http-` 前缀的会话 Cookie，消除 `localStorage` 被 XSS 窃取面 [[25]](https://datatracker.ietf.org/doc/html/rfc10017)。

![三类令牌在受众声明与生命周期上严禁跨职责混用](assets/06-authn-oidc-token/fig-02.svg)

---

## 第 2 章 · JWT 无状态吊销悖论：生命周期算术、刷新族轮换与验签致命漏洞

JWT（RFC 7519）取代集中式 Session 靠的是本地非对称验签零网络往返：IdP 私钥签发，下游 `200` 个网关实例各自内存验签，单次仅耗微秒级 CPU [[7]](https://datatracker.ietf.org/doc/html/rfc7519)。但「无状态」同时带来了吊销悖论：已签出的 JWT 在自然过期前无法单点撤回；若改回逐请求调 RFC 7662 `/introspect` 同步查库 [[11]](https://datatracker.ietf.org/doc/html/rfc7662)，全站流量又会 `1:1` 压向控制面；若把 TTL 放宽到 `24 h` 或 `7 d`，失窃令牌将长期失控。

### 2.1 无状态吊销悖论与 `jwt_window` 定量权衡模型

工程标准解是「短周期无状态 Access Token（`5–15 min`）+ 有状态单次轮换 Refresh Token」。设在线活跃用户数为 $`U`$，业务 API 总请求率为 $`Q_{\text{req}}`$，`access_token` TTL 为 $`T_{\text{jwt}}`$，下游 $`N_{\text{ver}}`$ 个验签节点按周期 $`T_{\text{jwks}}`$ 刷新公钥集。假设吊销事件在 $`[0, T_{\text{jwt}}]`$ 内均匀发生，则平均失控暴露窗口 $`E_{\text{mean}}`$、IdP 控制面总请求率 $`Q_{\text{idp}}`$ 与相对逐请求 Introspection 的降载倍数 $`R_{\text{load}}`$ 为：

$$
E_{\text{mean}} = \frac{T_{\text{jwt}}}{2}, \qquad Q_{\text{idp}} = \frac{U}{T_{\text{jwt}}} + \frac{N_{\text{ver}}}{T_{\text{jwks}}}, \qquad R_{\text{load}} = \frac{Q_{\text{req}}}{Q_{\text{idp}}}
$$

代入典型中大型生产网关规模——活跃用户 $`U = 300,000`$、业务总流量 $`Q_{\text{req}} = 150,000\text{ QPS}`$、验签节点 $`N_{\text{ver}} = 200`$、JWKS 缓存刷新周期 $`T_{\text{jwks}} = 600\text{ s}`$，直接运行仓库内的 `tools/arith.py jwt_window` 复算不同 TTL 档位下的量化指标：

```bash
$ for ttl in 60 300 900 1800 3600; do
    printf "TTL=%4ss -> " "$ttl"
    python3 tools/arith.py jwt_window 300000 150000 "$ttl" 200 600
  done
TTL=  60s -> mean exposure 30.0 s, IdP 5000.33 QPS (30.0x vs introspection)
TTL= 300s -> mean exposure 150.0 s, IdP 1000.33 QPS (150.0x vs introspection)
TTL= 900s -> mean exposure 450.0 s, IdP 333.67 QPS (449.6x vs introspection)
TTL=1800s -> mean exposure 900.0 s, IdP 167.00 QPS (898.2x vs introspection)
TTL=3600s -> mean exposure 1800.0 s, IdP 83.67 QPS (1792.8x vs introspection)
```

![短周期 300 秒 JWT 把暴露压到 150 秒且降载 150 倍](assets/06-authn-oidc-token/fig-03.svg)

对照复算曲线可见两股力量的交汇带：
- $`T_{\text{jwt}} = 60\text{ s}`$ 时平均暴露虽压至 `30.0 s`，但 `300,000` 在线客户端高频刷新将 IdP 推至 `5000.33 QPS`（降载仅 `30.0x`），弱网下极易抖动重登；$`T_{\text{jwt}} = 3600\text{ s}`$（`1 h`）时 IdP 虽降至 `83.67 QPS`（降载 `1792.8x`），但平均暴露达 `1800.0 s`，入侵止血过慢。
- **工程甜点区落在 `300 s`～`900 s`（`5–15 min`）**：取 $`T_{\text{jwt}} = 300\text{ s}`$ 时，平均失控暴露仅 `150.0 s`，IdP 控制面稳定在 `1000.33 QPS`（刷新 `1000.00 QPS` + JWKS 轮询 `0.33 QPS`），相对逐请求 Introspection 降载 `150.0x`（150 倍）；放宽至 `900 s` 时平均暴露 `450.0 s`，IdP 降至 `333.67 QPS`（降载 `449.6x`）。高危写操作（删集群、导密钥）再叠加实时 WebAuthn 二次确认（Step-up Auth）。

若业务连 `150.0 s` Bearer 窃取窗口都不容忍，需启用发送者约束令牌：东西向微服务用 RFC 8705 mTLS 证书绑定（校验 `cnf.x5t#S256`，见 [SEC-02](./02-tls-mtls-handshake.md) 与 [SEC-07](./07-spiffe-zero-trust.md)）[[14]](https://datatracker.ietf.org/doc/html/rfc8705)；前端/移动端用 RFC 9449 DPoP，以不可导出私钥对每次请求的 `htm`/`htu` 实时签名，使裸令牌脱离原设备私钥无法重放 [[13]](https://datatracker.ietf.org/doc/html/rfc9449)。

### 2.2 Refresh Token 单次轮换与 `family_id` 重用检测熔断

`access_token` 压到 `300 s` 后，存活 `8–24 h` 或 `7–30 d` 的 `refresh_token` 成为主攻目标。RFC 9700 要求公共客户端的刷新令牌要么做发送者约束、要么单次轮换并检测重用 [[6]](https://datatracker.ietf.org/doc/html/rfc9700) [[12]](https://datatracker.ietf.org/doc/html/rfc7009)：

1. **谱系建族与单向滚动**：首次登录建族 `family_id = fam_91a0` 并签发 `active` 态 $`RT_1`$；`300 s` 后续期时，IdP 用原子条件更新（`WHERE token_hash=H(RT_1) AND status='active'`）将 $`RT_1`$ 标为 `used` 并签发同族 $`RT_2`$。
2. **重放 `1 次` 整族爆破**：若 $`RT_1`$ 被窃，无论合法端先刷走 $`RT_2`$ 后攻击者提交旧 $`RT_1`$，还是攻击者抢刷 $`RT_2`$ 后合法端定时提交旧 $`RT_1`$，IdP 都会捕获到 `used` 态历史令牌被第 `1 次` 重复提交。此时绝不能仅拒单次请求，必须立即执行 `UPDATE refresh_tokens SET status='revoked' WHERE family_id='fam_91a0'` 将该族全部后代令牌（含攻击者手中的 $`RT_2`$）整族吊销并告警 SOC [[6]](https://datatracker.ietf.org/doc/html/rfc9700)。对弱网 TCP 断连重传，仅容许同源 IP + 同 TLS 指纹在 `≤ 3 s` 且后代令牌未消费时的幂等重放。

### 2.3 JWS 验签器的三大经典漏洞与硬防御代码

即便生命周期设计合理，验签库配置失当仍会让攻击者离线伪造管理员令牌。RFC 8725 与 Tim McLean 的经典披露指出了三类高频致命缺陷 [[8]](https://datatracker.ietf.org/doc/html/rfc7515) [[10]](https://datatracker.ietf.org/doc/html/rfc8725) [[15]](https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/)：

1. **`alg: "none"` 空签名绕过**：旧解析器轻信不可信请求头 `header.alg`；攻击者改写 `{"alg":"none","typ":"at+jwt"}` 并截空第三段签名，未锁算法白名单的服务端便直接放行管理员载荷 [[15]](https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/)。
2. **`RS256` → `HS256` 算法混淆（Key Confusion）**：服务端原用私钥签 `RS256`、用公开 PEM 公钥 `PUBKEY_PEM` 验签。若未锁定非对称算法，攻击者下载公开 `PUBKEY_PEM`，将 Header 改为对称 `"alg": "HS256"` 并拿公开公钥字节充当 HMAC 对称密钥伪签令牌，服务端误把公钥喂给 HMAC 校验而放行 [[10]](https://datatracker.ietf.org/doc/html/rfc8725) [[15]](https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/)。
3. **动态头部 `jku`/`x5u` SSRF 与 `jwk` 自签注入**：若验签器按令牌自报的 `jku`/`x5u` URL 拉取公钥或信任内嵌 `jwk`，攻击者既能用自控私钥自签令牌，又能指向 `http://169.254.169.254/latest/meta-data/` 发起云元数据 SSRF（详见 [SEC-14](./14-k8s-controlplane-security.md)）[[8]](https://datatracker.ietf.org/doc/html/rfc7515) [[10]](https://datatracker.ietf.org/doc/html/rfc8725)。

![算法白名单与令牌族追踪封死伪造验签和刷新重放](assets/06-authn-oidc-token/fig-04.svg)

符合 RFC 8725 与 RFC 9068 的生产级验签器必须遵循「不信头部选算法、不信头部找密钥、强类型化校验声明」三条铁律。下面给出可直接作为代码审查基线的 Python（`PyJWT >= 2.8` + `cryptography`）加固实现：

```python
import jwt
from jwt.exceptions import InvalidTokenError

# 1. 硬编码非对称算法白名单，彻底封死 alg:none 与 HS256 对称混淆（推荐 ES256 / EdDSA，兼容 RS256）
ALLOWED_ASYMMETRIC_ALGS = ("ES256", "EdDSA", "RS256")
EXPECTED_ISSUER = "https://idp.example.com"
EXPECTED_AUDIENCE = "https://deploy-api.example.com"
MAX_CLOCK_SKEW_SECONDS = 30  # 时钟偏置容忍严格 ≤ 30 s（配合 NTP 监控，见 SEC-04）


def verify_access_token(raw_token: str, trusted_key_store) -> dict:
    # 2. 验签前仅做无状态头部预检：拒绝外部密钥指针 jku/x5u 与自携公钥 jwk，强验 typ=at+jwt
    unverified_header = jwt.get_unverified_header(raw_token)
    for forbidden_hdr in ("jku", "x5u", "jwk", "x5c"):
        if forbidden_hdr in unverified_header:
            raise InvalidTokenError(f"forbidden JWS header present: {forbidden_hdr}")

    typ = (unverified_header.get("typ") or "").lower()
    if typ not in ("at+jwt", "application/at+jwt"):
        raise InvalidTokenError(f"explicit typing mismatch: got typ={typ!r}, want at+jwt")

    alg = unverified_header.get("alg")
    if alg not in ALLOWED_ASYMMETRIC_ALGS:
        raise InvalidTokenError(f"disallowed JWS algorithm: {alg!r}")

    kid = unverified_header.get("kid")
    if not isinstance(kid, str) or not (1 <= len(kid) <= 64) or not kid.isascii():
        raise InvalidTokenError("missing or malformed kid header")

    # 3. 仅从受信任、带防击穿限流的本地 JWKS 缓存按 kid 取公钥对象（绝不按令牌内 URL 回源）
    pub_key = trusted_key_store.get_asymmetric_public_key(kid, expected_alg=alg)

    # 4. 强制要求 exp/iat/iss/aud/sub 五项核心声明齐全，时钟宽限 ≤ 30 s
    return jwt.decode(
        raw_token,
        key=pub_key,
        algorithms=[alg],  # 仅允许与该公钥 kty 匹配的单一非对称算法
        issuer=EXPECTED_ISSUER,
        audience=EXPECTED_AUDIENCE,
        leeway=MAX_CLOCK_SKEW_SECONDS,
        options={"require": ["exp", "iat", "iss", "aud", "sub"]},
    )
```

请注意上面第 3 步留出的关键接口 `trusted_key_store.get_asymmetric_public_key(kid, expected_alg=alg)`：当每个公钥对象从 JWKS 解析入库时，还必须核对 JWK 的密钥类型 `kty`（例如 `kty="EC"` 且 `crv="P-256"` 只能配 `ES256`，`kty="OKP"` 且 `crv="Ed25519"` 只能配 `EdDSA`，`kty="RSA"` 且模长 `≥ 2048-bit` 才能配 `RS256`），从对象类型层面根绝将公钥字节流误喂给 HMAC 函数的可能。而这个 `trusted_key_store` 本身如何在高并发与恶意流量下同步公钥而不压垮 IdP，正是下一章要拆解的可用性生死线。

---

## 第 3 章 · JWKS 缓存击穿与未知 `kid` 放大雪崩：三级防击穿状态机与无损轮换

从单点登录故障复盘来看，无状态 JWT 架构最隐蔽的控制面单点恰恰藏在公钥分发接口 `/.well-known/jwks.json`（JSON Web Key Set，RFC 7517）上 [[9]](https://datatracker.ietf.org/doc/html/rfc7517)。表面上看，下游 `200` 个验签网关各自把 JWKS 公钥集缓存在进程内存里（常规缓存 TTL `600 s`），正常情况下 `150,000 QPS` 已知 `kid` 的业务请求在本地内存命中的耗时 `< 50 μs`，全集群对 IdP JWKS 端点的稳态请求率仅为 $`200 / 600 = 0.33\text{ QPS}`$。然而，一旦叠加不当的未知 `kid` 回源逻辑或错误顺序的密钥轮换操作，这套看似静态的公钥缓存会在数秒内演变为击穿认证控制面的雪崩风暴。

### 3.1 未知 `kid` 缓存击穿攻击（Unknown-`kid` DDoS）的放大机理

为了兼容密钥轮换，多数开源 JWKS 客户端默认采取一条危险策略：收到本地缓存不存在的 `kid` 时，立刻绕过 `600 s` 缓存向 `/.well-known/jwks.json` 发起同步 HTTP 拉取。在公网环境下，这条逻辑直接沦为无需认证的七层 DDoS 放大器：

1. **零成本穿透载荷**：攻击者每秒发送 `5,000 QPS` 伪造请求，每个 Bearer 头部填入随机 UUID 作为 `kid`（如 `"kid":"rnd-9f81c2..."`）。
2. **穿透缓存耗尽连接**：随机 `kid` 在本地内存 `100%` 未命中；若无冷却与合并，`5,000 QPS` 外部请求会 `1:1`（多跳验签时甚至成倍）转化为砸向 IdP 的 TLS/HTTP 回源洪峰。
3. **控制面反噬全站**：未前置 CDN 的 IdP 生成 `jwks.json` 常需查库或读 KMS/HSM 元数据（见 [SEC-05](./05-kms-hsm-envelope.md)），数千 QPS 会瞬间打满连接池，导致正常 `/authorize` 登录与 `/token` 刷新集体报 `503`。

### 3.2 三级防击穿状态机：Singleflight + 未知 `kid` 冷却窗 + `stale-if-error`

本地 `trusted_key_store` 必须构建三级保护环：

- **第一级：同进程 `Singleflight` 并发合并**。缓存满 `600 s` 或获准回源时，单进程内无论多少协程并发进入，仅放行唯一协程请求 `/.well-known/jwks.json`（超时 `1.5–2.0 s`），其余协程共享结果或读旧快照。
- **第二级：未知 `kid` 进程级冷却窗（Cooldown Limiter）**。切忌按 `kid` 哈希记负缓存（随机 `kid` 会撑爆内存 OOM）；正确做法是维护单调时间戳 `last_miss_refresh`：单实例每 `60 s` 最多因未知 `kid` 回源 `1 次`，冷却期内其余未知 `kid` 零网络开销直返 HTTP `401`。如此即便遭遇 `5,000 QPS` 随机 `kid` 洪泛，`200` 节点集群打向 IdP 的最坏峰值也被硬锁死在：

$$
Q_{\text{jwks,max}} = \frac{N_{\text{ver}}}{T_{\text{cooldown}}} = \frac{200}{60\text{ s}} \approx 3.33\text{ QPS}
$$

- **第三级：`stale-if-error` 宽限兜底（RFC 5861）+ 刷新抖动** [[16]](https://datatracker.ietf.org/doc/html/rfc5861)。`600 s` TTL 叠加 `±10%` 随机抖动打散同步波峰；若 IdP 短暂升级或报 `5xx`，验签器保留内存存量公钥进入 `24 h` 宽限期，保障数据面 `150,000 QPS` 不断流（与 [SEC-03](./03-pki-ca-revocation.md) OCSP Stapling 容灾一致），同时在 IdP 前置 CDN 配 `Cache-Control: public, max-age=300, stale-while-revalidate=60, stale-if-error=86400` [[16]](https://datatracker.ietf.org/doc/html/rfc5861)。

![单飞合并与未知 kid 冷却把 IdP 峰值锁在 3.33 QPS](assets/06-authn-oidc-token/fig-05.svg)

下面给出带进程级未知 `kid` 冷却窗、并发锁合并与 `24 h` `stale-if-error` 兜底的线程安全 JWKS 缓存核心实现：

```python
import json
import random
import threading
import time
import urllib.request
from jwt.algorithms import ECAlgorithm, OKPAlgorithm, RSAAlgorithm
from jwt.exceptions import InvalidTokenError


class ResilientJWKSStore:
    def __init__(self, jwks_uri: str, ttl_s: float = 600.0, cooldown_s: float = 60.0, stale_grace_s: float = 86400.0):
        self.jwks_uri = jwks_uri
        self.ttl_s = ttl_s
        self.cooldown_s = cooldown_s      # 单实例未知 kid 最小重拉间隔：60 s
        self.stale_grace_s = stale_grace_s  # 控制面故障陈旧宽限窗：24 h (86400 s)
        self._keys: dict[str, tuple[str, object]] = {}
        self._expires_at = 0.0
        self._stale_until = 0.0
        self._last_miss_refresh = 0.0
        self._refresh_lock = threading.Lock()

    def get_asymmetric_public_key(self, kid: str, expected_alg: str):
        now = time.monotonic()
        entry = self._keys.get(kid)
        if entry is not None and now < self._expires_at:
            return self._check_alg(entry, expected_alg)

        # 缓存过期，或遇到未知 kid 且已跨过 60 s 冷却窗：进入 Singleflight 锁合并刷新
        need_ttl_refresh = now >= self._expires_at
        can_probe_unknown_kid = entry is None and (now - self._last_miss_refresh >= self.cooldown_s)
        if need_ttl_refresh or can_probe_unknown_kid:
            with self._refresh_lock:
                now2 = time.monotonic()
                entry = self._keys.get(kid)
                if now2 >= self._expires_at or (entry is None and now2 - self._last_miss_refresh >= self.cooldown_s):
                    if entry is None:
                        self._last_miss_refresh = now2
                    self._fetch_and_swap(now2)
                entry = self._keys.get(kid)

        # 若刷新失败但尚在 24 h stale-if-error 宽限期内，继续用存量公钥服务
        if entry is not None and time.monotonic() < self._stale_until:
            return self._check_alg(entry, expected_alg)
        raise InvalidTokenError(f"unknown or expired signing kid: {kid!r}")

    def _fetch_and_swap(self, now: float) -> None:
        try:
            req = urllib.request.Request(self.jwks_uri, headers={"Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                doc = json.loads(resp.read(262144).decode("utf-8"))
            parsed = {}
            for jwk in doc.get("keys", []):
                if jwk.get("use", "sig") != "sig" or "kid" not in jwk:
                    continue
                kty = jwk.get("kty")
                if kty == "EC" and jwk.get("crv") == "P-256":
                    parsed[jwk["kid"]] = ("ES256", ECAlgorithm.from_jwk(json.dumps(jwk)))
                elif kty == "OKP" and jwk.get("crv") == "Ed25519":
                    parsed[jwk["kid"]] = ("EdDSA", OKPAlgorithm.from_jwk(json.dumps(jwk)))
                elif kty == "RSA":
                    parsed[jwk["kid"]] = ("RS256", RSAAlgorithm.from_jwk(json.dumps(jwk)))
            if parsed:
                jitter = random.uniform(0.9, 1.1)
                self._keys = parsed
                self._expires_at = now + self.ttl_s * jitter
                self._stale_until = now + self.stale_grace_s
        except Exception:
            # 回源超时或 5xx 时保留 self._keys 不清空，靠 _stale_until (24 h) 防断流
            pass

    @staticmethod
    def _check_alg(entry: tuple[str, object], expected_alg: str):
        bound_alg, pub_key = entry
        if bound_alg != expected_alg:
            raise InvalidTokenError(f"key alg mismatch: key={bound_alg}, token={expected_alg}")
        return pub_key
```

### 3.3 零断流非对称签名密钥轮换的五步时序

引入 `60 s` 冷却窗与 `600 s` 缓存后，若运维在轮换密钥时同秒生成 `k2`、立即切主签并删掉旧钥 `k1`，处于冷却态的节点在 `60 s` 内无法拉取 `k2` 会误判新令牌 `401`，而存量 `300 s` `k1` 令牌也会集体失效。无损轮换可按五步闭环执行（OIDC Core §10.1.1 只要求把新钥加进 JWK Set、并在一段合理时间内保留刚退役的签名密钥；`24 h` 预发布与双倍周期是本文的工程取值）[[4]](https://openid.net/specs/openid-connect-core-1_0.html)：

1. **预生成被动密钥对**：在 HSM/KMS 内产出 `kid = k2`（如 `ES256`），主签名仍保持 `k1`。
2. **提前 `24 h` 发布新公钥**：JWKS 同时暴露 `[k1, k2]`，线上签发仍 `100%` 用 `k1`。
3. **静默预热全网缓存**：跨过 CDN 与验签器 `600 s` TTL（推荐 `24 h`，紧急轮换亦需 `> 1200 s`），确保 `200` 个节点内存均已加载 `k2`。
4. **原子切换主签名指针为 `k2`**：新签 `300 s` JWT 携带 `kid = k2`，全网直接内存命中（`< 50 μs`），零额外回源。
5. **双倍周期后退役 `k1`**：旧公钥至少保留 $`T_{\text{retire}} > 2 \times \max(300\text{ s}, 600\text{ s}) = 1200\text{ s}`$（常规 `24 h`），待 `k1` 验签 QPS 归零后摘除；仅在 `k1` 私钥确证泄露时才立即移除并广播清缓存。

![先发公钥再切签名并保留双倍周期实现零断流轮换](assets/06-authn-oidc-token/fig-06.svg)

---

## 第 4 章 · 防钓鱼硬件鉴权：WebAuthn / FIDO2 源绑定如何终结 AiTM 与推送轰炸

只要首道身份鉴别能被欺骗，IdP 就会亲手给入侵者签发合法令牌。近年 Evilginx2 等实时中间人反向代理（AiTM）与 MFA 推送轰炸（Push Bombing）直接击穿了「口令 + 短信/TOTP/弹窗」防线。

### 4.1 为什么 6 位 TOTP 动态码与普通手机 Push 防不住 AiTM

RFC 6238 TOTP 每 `30 s` 产出一串 `6 位`十进制动态码：

$$
\text{TOTP} = \text{Truncate}\!\left(\text{HMAC-SHA-1}\!\left(K_{\text{shared}}, \left\lfloor \frac{T_{\text{unix}}}{30} \right\rfloor\right)\right) \bmod 10^6
$$

短信与 TOTP 与当前浏览器 TLS 会话和源域名（Origin）零密码学绑定 [[19]](https://pages.nist.gov/800-63-4/sp800-63b.html) [[20]](https://datatracker.ietf.org/doc/html/rfc6238)。受害者误入钓鱼域 `https://login-evil.example` 输入口令与 `6 位`动态码后，Evilginx2 在 `< 200 ms` 内（远小于 `30 s` 窗口）透传给真实 IdP 并截获 `Set-Cookie` 会话凭证，自此持久接管账户（Twilio 2022 年的通报援引外部研究，称同类短信钓鱼在仿冒登录页同时收集口令与一次性动态码，但没有写会话 Cookie 被截获 [[21]](https://www.twilio.com/en-us/blog/archive/2022/august-2022-social-engineering-attack)）。普通移动端 Push 同样既怕 AiTM 同步透传，又怕攻击者凭泄露口令高频刷弹窗诱导误触 [[22]](https://web.archive.org/web/20220920003333/https://www.uber.com/newsroom/security-update)。因此 NIST SP 800-63B 将无源绑定 TOTP/Push 归为 `AAL1` / `AAL2`，明确最高等级 `AAL3` 需采用硬件绑定的验证方假冒抗性非对称鉴别器 [[19]](https://pages.nist.gov/800-63-4/sp800-63b.html)。

![源绑定 FIDO2 硬件签名从协议层阻断实时反向代理钓鱼](assets/06-authn-oidc-token/fig-07.svg)

### 4.2 WebAuthn Level 3 与 CTAP2 的密码学源绑定（Origin Binding）解剖

FIDO2 体系由两部分组成：浏览器向 Web 应用暴露的标准接口 W3C WebAuthn（Web Authentication Level 3）[[17]](https://www.w3.org/TR/webauthn-3/)，以及操作系统/浏览器通过 USB、NFC 或低功耗蓝牙（BLE，含跨设备混合传输 caBLE / Hybrid Transport）与硬件安全密钥（如 YubiKey 5）或平台内置安全芯片（Apple Secure Enclave、TPM 2.0）通信的 CTAP2（Client to Authenticator Protocol v2.2）[[18]](https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html)。

它之所以能从数学与协议层阻断实时反向代理钓鱼，靠的是把「域名核对」这件事从容易走神的人眼转移到了不可绕过的浏览器内核 + 硬件私钥签名链上（W3C WebAuthn Level 3 规范 `§7.2` 断言验签流程）[[17]](https://www.w3.org/TR/webauthn-3/)：

1. **按依赖方标识（`RP ID`）隔离密钥对**：首次在真实域 `https://idp.example.com` 注册时声明 `rp.id = "idp.example.com"`，硬件认证器在芯片内生成不可导出的 P-256 椭圆曲线私钥（COSE `-7` `ES256`）并与该 `rp.id` 强绑定。
2. **钓鱼代理 `< 200 ms` 透传挑战亦必败**：受害者误入 `https://login-evil.example` 时，即便反向代理在 `< 200 ms` 内中继真实 IdP 的 `32 B` 随机 `challenge` 并调用 `navigator.credentials.get({ publicKey })`：
   - **第一道死锁（RP ID 域边界拦截）**：若钓鱼页声称 `rpId: "idp.example.com"`，浏览器核对地址栏真实源 `https://login-evil.example` 发现跨域，直接抛出 `SecurityError` 拒不唤醒硬件密钥。
   - **第二道死锁（`clientDataJSON.origin` 焊死真实钓鱼源）**：若钓鱼页改填 `rpId: "login-evil.example"`，认证器既查不到原凭证，且网页脚本无法伪造 `clientDataJSON`——该结构由浏览器内核亲自序列化，固定写入地址栏真实源：

```json
{
  "type": "webauthn.get",
  "challenge": "8f2kL9_qW3mZ7vR1pX4nC6bV0yT5hJ2dG8sA4eU1oI",
  "origin": "https://login-evil.example",
  "crossOrigin": false
}
```

3. **双重哈希签名与服务端 `403` 拒止**：硬件认证器拼装二进制 `authenticatorData`（前 `32 B` 为 `rpIdHash = SHA-256("login-evil.example")`，接 `1 B` 物理触摸/核验标志 `UP`/`UV` 与 `4 B` 递增计数器 `signCount`），用芯片内私钥做 `ES256` 签名：

$$
\sigma = \text{Sign}_{sk_{\text{cred}}}\!\Bigl(\text{authenticatorData} \;\|\; \text{SHA-256}(\text{clientDataJSON})\Bigr)
$$

钓鱼代理回传断言后，真实 IdP 按规范 `§7.2` 核对 `origin` 与 `rpIdHash` 双双失配；若代理篡改 `clientDataJSON` 中的 `origin`，`SHA-256` 摘要即变导致 `ES256` 验签失败，服务端直接返回 HTTP `403` 拒止 [[17]](https://www.w3.org/TR/webauthn-3/)。

![WebAuthn 将来源域名签入挑战数据使钓鱼代理验签必败](assets/06-authn-oidc-token/fig-08.svg)

### 4.3 同步通行密钥与硬件绑定密钥（`AAL3`）分层及恢复防降级

- **同步 Passkeys（云端加密同步）**：具源绑定防钓鱼能力（满足 `AAL2` 增强要求），换机体验顺滑，适合全员日常办公 SSO 与外部用户。
- **硬件绑定密钥（Device-Bound FIDO2 Security Keys）**：私钥永久封存在物理安全密钥芯片内不可导出，达 NIST `AAL3` 最高级 [[18]](https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html) [[19]](https://pages.nist.gov/800-63-4/sp800-63b.html)。生产 K8s 控制面、云根账号、KMS/Vault、CI 发布与 IdP 管理员应通过 AAGUID 白名单绑定至少 `2 把`物理密钥（主力 + 异地冷备）。
- **封死恢复降级旁路**：避免「平时登录验 FIDO2、遗失恢复走短信或电话核身」；`AAL3` 恢复仅允许使用备份硬件密钥或经多人审批 + 实时视频核身重签硬件凭证。

---

## 第 5 章 · 身份与令牌控制面故障复盘（2022–2026）

2022–2026 年间四起公开事故对应了动态码被中继、推送轰炸、认证后 Cookie 被盗与签名私钥跨云越界四类失陷模式。

![四起公开身份失守事故倒逼防钓鱼鉴权与签名密钥隔离](assets/06-authn-oidc-token/fig-09.svg)

### 5.1 【公开事故】Twilio 员工短信钓鱼与凭据失窃（`2022.08`）

2022 年 7 月中旬起，攻击者向 Twilio 现任与前员工发送数百条冒充 IT 的短信（称口令过期或排班变更），链接指向仿冒的 Twilio Okta 登录页；部分员工输入凭据后，攻击者用其访问内部管理工具，调查结论为 `209` 家客户与 `93` 个 Authy 用户的账户受影响（8 月 24 日中期通报为 `163` 家）。Twilio 援引外部研究称同一团伙（0ktapus）在仿冒页同时收集口令与一次性动态码，Twilio 遭遇的手法与之相似 [[21]](https://www.twilio.com/en-us/blog/archive/2022/august-2022-social-engineering-attack)。通报没有写 MFA 如何被绕过；动态码不校验登录页域名是本书的归纳。整改措施包括加强双因素防护并向全员配发 FIDO2 令牌、提高 Okta 集成应用的令牌刷新频率 [[21]](https://www.twilio.com/en-us/blog/archive/2022/august-2022-social-engineering-attack)。

### 5.2 【公开事故】Uber 承包商账户 MFA 推送误批失陷（`2022.09`）

Uber 通报称攻击者「很可能」是在暗网买到承包商的公司口令（该承包商个人设备此前感染恶意软件），随后反复尝试登录，承包商每次都收到双因素登录批准请求，起初挡住了访问，最终接受了其中一次；登录后又访问了其他几名员工账户，最终拿到 G-Suite、Slack 等工具的较高权限，并在全员 Slack 频道发帖；通报没有写共享脚本或硬编码特权凭据，也称未见攻击者访问面向用户的生产系统（机密治理见 [SEC-09](./09-secrets-vault-ha.md)）[[22]](https://web.archive.org/web/20220920003333/https://www.uber.com/newsroom/security-update)。Uber 通报只写了「进一步收紧 MFA 策略」；可借鉴的对策是停用盲点式 Push、加上连续拒批冻结限流并切至本机物理触发的 FIDO2。

### 5.3 【公开事故】CircleCI 已认证会话 Cookie 窃取（`2023.01`）

2022-12-16 一名工程师的笔记本感染未被杀毒软件检出的恶意软件，攻击者窃取已通过 2FA 的 SSO 会话 Cookie 在异地冒充该员工，借其签发生产访问令牌的权限于 12-22 导出客户环境变量、令牌与密钥（数据静态加密，但加密密钥从运行进程中被提取） [[23]](https://circleci.com/blog/jan-4-2023-incident-report/)。这警示 FIDO2 只保登录瞬间：生产敏感操作需叠加 `max_age=0` WebAuthn 二次断言、受管终端 mTLS 证明与 DPoP 硬件绑定会话 [[13]](https://datatracker.ietf.org/doc/html/rfc9449) [[23]](https://circleci.com/blog/jan-4-2023-incident-report/)。

### 5.4 【公开事故】Microsoft Storm-0558 签名密钥被盗与令牌伪造（`2023.07`）

`Storm-0558` 利用一枚 2016 年创建、原定 2021 年 3 月退役却迟迟未退役的消费者域（MSA）签名私钥，结合 SDK 未区分消费者与企业签名密钥、使企业域（Entra ID）邮件应用接受该密钥的验签缺陷，伪造令牌访问 `22` 家机构及 `500` 余名个人的 Exchange Online 邮箱；密钥如何被盗至今未查明，微软 2023-09 提出的崩溃转储（Crash Dump）假说已于 2024-03 更正为没有找到含该密钥的转储 [[24]](https://www.cisa.gov/resources-tools/resources/CSRB-Review-Summer-2023-MEO-Intrusion)。CSRB 报告列出的云服务商最佳实践包括：自动定期轮换密钥，把密钥存放在隔离的密钥系统中、可行时用专用 HSM 并尽量少释放密钥（见 [SEC-05](./05-kms-hsm-envelope.md)），限制密钥作用范围，以及有状态令牌校验 [[24]](https://www.cisa.gov/resources-tools/resources/CSRB-Review-Summer-2023-MEO-Intrusion)。

---

## 第 6 章 · Runbook：认证协议、JWT 验签与 JWKS 高可用加固排障清单

上线统一认证网关、整改微服务 JWT 验签库或处置线上 `401` 波动与可疑令牌重放时，逐项核对以下 12 条量化门禁（所有阻断变更先开影子日志观察 `24 h` 确认零误杀后再切强制）：

- [ ] **OAuth 2.1 授权流收敛与 PKCE S256 门禁**：扫描 IdP 元数据 `curl -fsS https://idp.example.com/.well-known/openid-configuration | jq '{grant_types_supported, response_types_supported, code_challenge_methods_supported}'`；判定阈值：`response_types_supported` 不含 `token`/`id_token token`（隐式流），`grant_types_supported` 不含 `password`（ROPC），`code_challenge_methods_supported` 仅含 `["S256"]`（禁 `plain`），单次 `code` TTL `≤ 60 s`；不达标则下线旧流并在客户端配置层开启 PKCE。
- [ ] **回调地址 `redirect_uri` 字节级精确匹配审计**：导出 IdP 全部注册客户端的回调白名单；判定阈值：含 `*` 通配符、正则模糊匹配或非本地明文 `http://` 的客户端数量 `= 0`；发现任意宽泛匹配立即收敛为精确 HTTPS URI。
- [ ] **RFC 9068 显式类型化与 `aud` 受众硬隔离验证**：构造自动化集成测试，向受保护业务 API 发送同 IdP 签发的合法 `id_token`（`typ: JWT`, `aud: client_id`）及另一微服务的 `access_token`；判定阈值：两项越界请求均 `100%` 返回 HTTP `401`；若返回 `200` 则立即修补网关 `typ == "at+jwt"` 与精确 `aud` 断言。
- [ ] **无状态 JWT 生命周期与控制面容量复算**：核查线上 `access_token` 的 `exp - iat` 差值并运行 `python3 tools/arith.py jwt_window <活跃用户> <业务QPS> <TTL> <验签节点数> <JWKS_TTL>`；判定阈值：常规业务 `access_token` TTL 落在 `300–900 s`（`5–15 min`），IdP `/token` 峰值利用率 `< 40%` 容量上限；超长 TTL（`> 3600 s`）令牌限期压缩。
- [ ] **Refresh Token 单次轮换与 `family_id` 重放熔断演练**：在预发环境用同一枚已消费的旧 `refresh_token` 间隔 `5 s` 发起第 `2` 次 `/token` 请求；判定阈值：IdP 返回 `400 invalid_grant` 且同 `family_id` 下最新一代 `refresh_token` 同步变为 `revoked` 状态，SOC 收到重放告警；未整族失效则补齐原子事务与谱系表吊销逻辑。
- [ ] **JWS 算法白名单与 `RS256`→`HS256` 混淆红队测试**：使用测试脚本分别发送 `alg: "none"` 空签名令牌、以服务端公开公钥作 HMAC 密钥签名的 `alg: "HS256"` 令牌，以及含 `jku`/`x5u`/`jwk` 头部的令牌；判定阈值：三类畸形载荷 `100%` 在微秒级预检阶段被拒止（HTTP `401`），网关零外部出向连接产生。
- [ ] **时钟偏置容忍窗口（Leeway）与主机 NTP 巡检**：检查各语言 JWT 解析库 `leeway` / `clockSkew` 配置及节点 `chronyc tracking`；判定阈值：验签器 `leeway ≤ 30 s` 且全集群节点系统时钟偏移 `< 100 ms`；禁止用调大 `leeway`（如 `300 s`）掩盖主机 NTP 失步。
- [ ] **未知 `kid` 洪泛防击穿压测**：在隔离压测环境向验签网关打入 `5,000 QPS` 随机 UUID `kid` 的伪造 Bearer 请求持续 `120 s`，抓取上游 IdP JWKS 访问计数；判定阈值：单验签实例回源请求率 `≤ 1 次 / 60 s`（`200` 节点集群总回源 `≤ 3.33 QPS`），网关内存增长 `< 10 MiB`（无无界负缓存泄漏）。
- [ ] **IdP JWKS 控制面故障 `stale-if-error` 断网演练**：在混沌演练环境将上游 `/.well-known/jwks.json` 注入 `503` 错误持续 `30 min`；判定阈值：存量已缓存公钥在 `24 h` 宽限窗内正常维持验签，业务接口成功率保持 `100%`（零连带雪崩），同时触发 `jwks_refresh_error_total` 告警通知值班 SRE。
- [ ] **非对称签名密钥零断流轮换门禁**：审查 KMS/IdP 密钥轮换流水线状态机；判定阈值：新公钥 `k2` 在切换主签名前提前发布 `≥ 24 h`（紧急轮换亦须 `> 2 × JWKS_TTL`），旧公钥 `k1` 在停签后保留 `> 1200 s`（常规 `24 h`）且确认 `jwt_verify_total{kid="k1"} == 0` 后再摘除。
- [ ] **签名私钥 HSM 硬件驻留与跨域隔离核查**：审计 IdP 签名密钥存储后端与 `iss` 路由表；判定阈值：生产签名私钥 `100%` 驻留于 HSM/KMS（不可导出明文，主机进程 Crash Dump 零私钥残留），办公网、客户消费者域与生产基础设施域使用完全独立的密钥集与 `iss` URI。
- [ ] **特权身份防钓鱼 FIDO2 `AAL3` 覆盖率与恢复通道加固**：导出具备生产集群变更、云根账号、KMS/Vault 与 CI 发布权限的特权用户名单；判定阈值：`100%` 绑定至少 `2 把`硬件安全密钥（禁用短信、TOTP 与普通 Push 回退），自助恢复流程零短信/口令降级旁路。

---

## 延伸阅读

- 若需排查底层非对称签名（RSA-PSS、ECDSA P-256、Ed25519）的随机数熵源风险与 CPU 吞吐，回看 [SEC-01｜工程密码学底座](./01-crypto-primitives-pitfalls.md)；若需将无状态 Bearer 令牌升级为双向 mTLS 证书绑定令牌（RFC 8705），结合 [SEC-02｜TLS 1.3 与双向 mTLS 工程](./02-tls-mtls-handshake.md) 与下一篇 [SEC-07｜零信任网络与工作负载身份（SPIFFE/SPIRE）](./07-spiffe-zero-trust.md)。
- 关于 IdP 签名私钥背后的 HSM 硬件边界、KMS 调用配额与防冷启动限流自锁，详见上一篇 [SEC-05｜硬件安全模块与信封加密](./05-kms-hsm-envelope.md)；拿到可信身份主体 `sub` 后如何做细粒度 RBAC/Zanzibar 鉴权及压低 OPA 评估延迟，接着读 [SEC-08｜细粒度授权与策略引擎](./08-iam-rbac-policy.md)。
- 本篇 `jwt_window` 暴露窗口与控制面降载公式的完整参数敏感度表及复算脚本说明，汇总在 [SEC-22｜安全工程算术速查](./22-security-arithmetic.md) 第 3 章；线上疑似令牌泄露与身份控制面故障的五分钟止血总表见 [SEC-21｜安全与韧性 Runbook 总表](./21-security-runbook-index.md)。

## 参考文献

[1] D. Hardt, A. Parecki (Ed.), T. Lodderstedt (IETF OAuth WG). *The OAuth 2.1 Authorization Framework (draft-ietf-oauth-v2-1-17)* (2026) [https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1)
[2] D. Hardt (Ed.). *RFC 6749: The OAuth 2.0 Authorization Framework* (2012) [https://datatracker.ietf.org/doc/html/rfc6749](https://datatracker.ietf.org/doc/html/rfc6749)
[3] N. Sakimura, J. Bradley, N. Agarwal. *RFC 7636: Proof Key for Code Exchange by OAuth Public Clients (PKCE)* (2015) [https://datatracker.ietf.org/doc/html/rfc7636](https://datatracker.ietf.org/doc/html/rfc7636)
[4] N. Sakimura et al. *OpenID Connect Core 1.0 incorporating errata set 2* (2023) [https://openid.net/specs/openid-connect-core-1_0.html](https://openid.net/specs/openid-connect-core-1_0.html)
[5] V. Bertocci. *RFC 9068: JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens* (2021) [https://datatracker.ietf.org/doc/html/rfc9068](https://datatracker.ietf.org/doc/html/rfc9068)
[6] T. Lodderstedt et al. *RFC 9700: Best Current Practice for OAuth 2.0 Security* (2025) [https://datatracker.ietf.org/doc/html/rfc9700](https://datatracker.ietf.org/doc/html/rfc9700)
[7] M. Jones, J. Bradley, N. Sakimura. *RFC 7519: JSON Web Token (JWT)* (2015) [https://datatracker.ietf.org/doc/html/rfc7519](https://datatracker.ietf.org/doc/html/rfc7519)
[8] M. Jones, J. Bradley, N. Sakimura. *RFC 7515: JSON Web Signature (JWS)* (2015) [https://datatracker.ietf.org/doc/html/rfc7515](https://datatracker.ietf.org/doc/html/rfc7515)
[9] M. Jones. *RFC 7517: JSON Web Key (JWK)* (2015) [https://datatracker.ietf.org/doc/html/rfc7517](https://datatracker.ietf.org/doc/html/rfc7517)
[10] Y. Sheffer, D. Hardt, M. Jones. *RFC 8725: JSON Web Token Best Current Practices* (2020) [https://datatracker.ietf.org/doc/html/rfc8725](https://datatracker.ietf.org/doc/html/rfc8725)
[11] J. Richer (Ed.). *RFC 7662: OAuth 2.0 Token Introspection* (2015) [https://datatracker.ietf.org/doc/html/rfc7662](https://datatracker.ietf.org/doc/html/rfc7662)
[12] T. Lodderstedt, S. Dronia, M. Scurtescu. *RFC 7009: OAuth 2.0 Token Revocation* (2013) [https://datatracker.ietf.org/doc/html/rfc7009](https://datatracker.ietf.org/doc/html/rfc7009)
[13] D. Fett et al. *RFC 9449: OAuth 2.0 Demonstrating Proof of Possession (DPoP)* (2023) [https://datatracker.ietf.org/doc/html/rfc9449](https://datatracker.ietf.org/doc/html/rfc9449)
[14] B. Campbell et al. *RFC 8705: OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens* (2020) [https://datatracker.ietf.org/doc/html/rfc8705](https://datatracker.ietf.org/doc/html/rfc8705)
[15] Tim McLean. *Critical vulnerabilities in JSON Web Token libraries* (2015) [https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/](https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/)
[16] M. Nottingham. *RFC 5861: HTTP Cache-Control Extensions for Stale Content* (2010) [https://datatracker.ietf.org/doc/html/rfc5861](https://datatracker.ietf.org/doc/html/rfc5861)
[17] W3C Web Authentication Working Group. *Web Authentication: An API for accessing Public Key Credentials Level 3* (W3C Recommendation, 2026) [https://www.w3.org/TR/webauthn-3/](https://www.w3.org/TR/webauthn-3/)
[18] FIDO Alliance. *Client to Authenticator Protocol (CTAP) v2.2* (2025) [https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html](https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html)
[19] NIST. *Special Publication 800-63B-4: Digital Identity Guidelines — Authentication and Authenticator Management* (2025) [https://pages.nist.gov/800-63-4/sp800-63b.html](https://pages.nist.gov/800-63-4/sp800-63b.html)
[20] D. M'Raihi et al. *RFC 6238: TOTP: Time-Based One-Time Password Algorithm* (2011) [https://datatracker.ietf.org/doc/html/rfc6238](https://datatracker.ietf.org/doc/html/rfc6238)
[21] Twilio. *Incident Report: Employee and Customer Account Compromise* (2022-08-07 首发，2022-10-27 调查结论) [https://www.twilio.com/en-us/blog/archive/2022/august-2022-social-engineering-attack](https://www.twilio.com/en-us/blog/archive/2022/august-2022-social-engineering-attack)
[22] Uber Team. *Security update* (2022-09-16，09-19 更新) [https://web.archive.org/web/20220920003333/https://www.uber.com/newsroom/security-update](https://web.archive.org/web/20220920003333/https://www.uber.com/newsroom/security-update)
[23] Rob Zuber (CircleCI). *CircleCI Jan 4, 2023 security incident report* (2023-01-12) [https://circleci.com/blog/jan-4-2023-incident-report/](https://circleci.com/blog/jan-4-2023-incident-report/)
[24] CISA Cyber Safety Review Board (CSRB). *Review of the Summer 2023 Microsoft Exchange Online Intrusion* (2024) [https://www.cisa.gov/resources-tools/resources/CSRB-Review-Summer-2023-MEO-Intrusion](https://www.cisa.gov/resources-tools/resources/CSRB-Review-Summer-2023-MEO-Intrusion)
[25] A. Parecki, P. De Ryck, D. Waite. *RFC 10017: OAuth 2.0 for Browser-Based Applications* (2026) [https://datatracker.ietf.org/doc/html/rfc10017](https://datatracker.ietf.org/doc/html/rfc10017)

---

上一篇：[SEC-05｜密码与证书｜硬件安全模块与信封加密：HSM/KMS 密钥分层、DEK/KEK 轮换算术、解密限流与冷启动自锁防护](./05-kms-hsm-envelope.md) · [目录](./README.md) · 下一篇：[SEC-07｜身份与机密｜零信任网络与工作负载身份：BeyondCorp 去边界架构、SPIFFE/SPIRE 短周期签发与跨集群身份联邦](./07-spiffe-zero-trust.md)
