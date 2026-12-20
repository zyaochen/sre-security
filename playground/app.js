/* ==========================================================================
   SRE-Security 手绘交互游乐场 · Modules
   8 个模块：熵穷举 / TLS 握手风暴 / 证书轮换 / OCSP 硬失败 /
   JWT TTL / KMS 包络 / RBAC 组合爆炸 / 安全剧场。
   数字口径取自 calc/01,02,03,04,05,06,08 与正文。
   ========================================================================== */
(function () {
  "use strict";

  const PG = window.PG;
  const { appState, awardBadge } = PG;
  const {
    $, esc, f1, toneVar, mkRng, hashSeed,
    sketchLine, sketchArrow, sketchRect, sketchCircle, sketchZigzag, sketchSpeechBubble,
    svgText, measureApprox, formatTs, wrapSvg,
    renderStatusCard, renderExplainer,
    setCaption, setPlaybackUI, stopPlayback,
  } = PG;

  /* =========================================================================
     TAB 0: 凭据信息熵与穷举（calc/01 model2 credential entropy）
     ========================================================================= */

  const tabEntropy = {
    len: 12, alpha: 64, rateExp: 12, // rate = 10^rateExp guesses/s
    bits() { return this.len * Math.log2(this.alpha); },
    crackYears() { return Math.pow(2, this.bits() - 1) / Math.pow(10, this.rateExp) / (365.25 * 86400); },
    render() {
      const W = 780, H = 440;
      let svg = "";
      const bits = this.bits(), yrs = this.crackYears();
      const benchmarks = [
        { label: "CVE-2008-0166 PID 15-bit 退化", b: 15, tone: "red" },
        { label: "人工 8 位密码 (A=62)", b: 8 * Math.log2(62), tone: "red" },
        { label: "你当前", b: bits, tone: bits >= 128 ? "green" : bits >= 64 ? "amber" : "red", active: true },
        { label: "12 位 Base64 短串", b: 12 * 6, tone: "amber" },
        { label: "22 位机器 Token", b: 132, tone: "green" },
      ];
      const x0 = 96, x1 = W - 40, yB = 320;
      const wBar = 100;
      benchmarks.forEach((b, i) => {
        const x = x0 + i * 130;
        const h = (Math.log2(b.b + 1) / Math.log2(140)) * 200;
        svg += sketchRect(x, yB - h, wBar, h, { seed: `en-${i}`, fill: b.active ? toneVar(b.tone, "fill") : "var(--paper-card)", stroke: toneVar(b.tone, "stroke"), width: b.active ? 3 : 2 });
        svg += svgText(x + wBar / 2, yB - h - 8, `${b.b.toFixed(0)}bit`, { size: 11, mono: true, weight: 700, fill: toneVar(b.tone, "text") });
        svg += svgText(x + wBar / 2, yB + 16, b.label, { size: 8.5, fill: b.active ? "var(--ink)" : "var(--ink-muted)" });
      });
      // NIST 128 line
      const nistY = yB - (Math.log2(128) / Math.log2(140)) * 200;
      svg += sketchLine(x0, nistY, x1, nistY, { seed: "en-nist", stroke: "var(--blue-stroke)", width: 2, dashed: "6 4", single: true });
      svg += svgText(x1, nistY - 8, "NIST ≥ 128 bit", { anchor: "end", size: 10, mono: true, fill: "var(--blue-stroke)" });

      const fmtT = (y) => y < 1 / 1000 ? `${(y * 1000 * 86400 / 365).toFixed(0)}小时` : y < 1 ? `${(y * 365).toFixed(1)}天` : y < 1000 ? `${y.toFixed(0)}年` : `≈${(y / 1e6).toFixed(0)}M年`;
      svg += sketchRect(70, 360, W - 140, 74, { seed: "en-card", fill: bits >= 128 ? "var(--green-fill)" : bits >= 64 ? "var(--amber-fill)" : "var(--red-fill)", stroke: "var(--ink)", width: 2    , shadow: true });
      svg += svgText(94, 386, `${this.len} 字符 × A=${this.alpha}：${bits.toFixed(1)} bit 熵，攻击 ${(10 ** this.rateExp / 1e12).toFixed(0)} TH/s 下平均 ${fmtT(yrs)} 破`, { anchor: "start", size: 12, mono: true, weight: 700, fill: "var(--ink)" });
      svg += svgText(94, 412, bits >= 128 ? "✓ 过 NIST 128 bit 门槛：暴力穷举在物量上不可行" : bits >= 64 ? "✱ 过暴力穷举但不过 NIST；用于长期机密的应提高到 128 bit" : "✗ 暴力穷举可接受：请增大长度或字母表", { anchor: "start", size: 11.5, weight: 700, fill: bits >= 128 ? "var(--green-text)" : bits >= 64 ? "var(--amber-text)" : "var(--red-text)" });

      $("stage-host").innerHTML = wrapSvg(W, H, svg);
      setCaption(
        `香农熵 = 长度 × log2(alphabet)：${this.len} × ${Math.log2(this.alpha).toFixed(1)} = ${bits.toFixed(1)} bit。穷举均值 = 2^(熵-1) / 攻击吞吐——攻击方 GPU 速率指数上升，增加字母表比增加长度的价更高。拖长度与字母表看熵怎么变。`,
        bits < 64
      );
      setPlaybackUI(0, 0, false);
      $("stage-title").textContent = "凭据熵：字母表与长度的等价纸牌";
      $("stage-subtitle").textContent = "穷举均值 = 2^(熵-1)/攻击吞吐——字母表比长度更贵";
      $("stage-header-extra").innerHTML = `<span class="stamp-badge" style="color:${bits >= 128 ? "var(--green-stroke)" : bits >= 64 ? "var(--amber-stroke)" : "var(--red-stroke)"}">${bits.toFixed(0)}bit</span>`;

      $("invariant-panel").innerHTML = renderStatusCard(
        bits >= 128 ? "ok" : bits >= 64 ? "warn" : "violated",
        "机密强度",
        `${bits.toFixed(1)} bit`,
        [
          { label: "长度", val: `${this.len}`, cls: "blue" },
          { label: "字母表", val: `${this.alpha}`, cls: "blue" },
          { label: "熵", val: `${bits.toFixed(1)} bit`, cls: bits >= 128 ? "green" : "amber" },
          { label: "穷举均值", val: fmtT(yrs), cls: bits >= 128 ? "green" : "red" },
        ]
      );

      $("controls-panel").innerHTML = `
        <div class="panel-heading"><span>凭据构成</span></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>长度 = <strong>${this.len}</strong> 字符</span></div>
          <input class="ctrl-slider" type="range" min="4" max="32" step="1" value="${this.len}" data-en="len" /></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>字母表 = <strong>${this.alpha}</strong>（62=字母数字、64=Base64、95=全 ASCII）</span></div>
          <input class="ctrl-slider" type="range" min="16" max="95" step="1" value="${this.alpha}" data-en="alpha" /></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>攻击速率 = 10^<strong>${this.rateExp}</strong> guesses/s（12=1 TH/s）</span></div>
          <input class="ctrl-slider" type="range" min="6" max="15" step="1" value="${this.rateExp}" data-en="rateExp" /></div>
      `;

      $("explainer-panel").innerHTML = renderExplainer(
        "为什么「一样的长度」能差 5 个数量级？",
        `<p>穷举期望时间是 2^(熵-1) / 攻击速率。熵 = 长度 × log2(字母表)——字母表从 16(hex) 到 64(Base64) 就把每字符的贡献从 4bit 提到 6bit，同样长度直接多 50% 熵。GPU 攻击速率按 TH/s 还在涨，「够用」必须看 NIST ≥128 bit。</p>
         <ul>
           <li><strong>数字</strong>：8 位字母数字密码 = 47.6bit，100 GH/s 下 ~ 18 天；12 位 Base64 = 72bit，1 TH/s 下 ~74 年；22 位机器 Token = 132bit，超出暴力穷举可行性。</li>
           <li><strong>CVE-2008-0166</strong>：Debian OpenSSL 只用 PID 当随机源，熵退化到 15 bit——全网 TLS 密钥 2 天内全部可破。</li>
           <li><strong>遁藏</strong>：机器机密用 32B（256bit）随机；口令从字母表扣不出熵，只能用 KDF（argon2/scrypt）加大穷举单价。</li>
         </ul>`,
        "../01-crypto-primitives-pitfalls/",
        "SEC-01 密码原语与常见陷阱"
      );

      $("controls-panel").querySelectorAll("[data-en]").forEach((el) => {
        el.oninput = () => { this[el.dataset.en] = Number(el.value); this.render(); };
      });
      if (bits >= 128) awardBadge("entropy_128");
    },
    next() {}, prev() {}, seek() {},
    reset() { stopPlayback(); this.len = 12; this.alpha = 64; this.rateExp = 12; this.render(); },
  };

  /* =========================================================================
     TAB 1: TLS 握手风暴 CPU（calc/02 model1）
     ========================================================================= */

  const tabTls = {
    connQps: 10000, sign: "ecdsa", // ecdsa|rsa2048|rsa4096
    throughputGbps: 40,
    signUs() { return { ecdsa: 35, rsa2048: 450, rsa4096: 1800 }[this.sign]; },
    hsCores() { return this.connQps * this.signUs() / 1e6; },
    recCores() { return (this.throughputGbps * 1e9 / 8 * 1.2) / 3e9; },
    total() { return this.hsCores() + this.recCores(); },
    render() {
      const W = 780, H = 440;
      let svg = "";
      const hs = this.hsCores(), rec = this.recCores(), tot = this.total();

      const lanes = [
        { icon: "🔐", name: `握手非对称 ${this.sign === "ecdsa" ? "ECDSA P-256 (35us)" : this.sign === "rsa2048" ? "RSA-2048 (450us)" : "RSA-4096 (1800us)"}`, v: hs, tone: "purple" },
        { icon: "📦", name: `AEAD 记录层 1.2cpb`, v: rec, tone: "blue" },
        { icon: "🧠", name: "网关总核数", v: tot, tone: tot > 32 ? "red" : "green" },
      ];
      const x0 = 96, x1 = W - 40, yB = 330;
      const maxC = Math.max(40, tot * 1.2);
      lanes.forEach((l, i) => {
        const h = (l.v / maxC) * 200;
        const x = x0 + i * 170;
        svg += sketchRect(x + 60, yB - h, 100, h, { seed: `tl-${i}`, fill: toneVar(l.tone, "fill"), stroke: toneVar(l.tone, "stroke"), width: 2, shadow: i === 2 });
        svg += svgText(x + 110, yB - h - 8, `${l.v.toFixed(1)} 核`, { size: 11.5, mono: true, weight: 700, fill: toneVar(l.tone, "text") });
        svg += svgText(x + 110, yB + 18, l.name, { size: 9, weight: 700, fill: "var(--ink)" });
      });
      const limY = yB - (32 / maxC) * 200;
      svg += sketchLine(x0, limY, x1, limY, { seed: "tl-lim", stroke: "var(--red-stroke)", width: 2, dashed: "6 4", single: true });
      svg += svgText(x1 - 8, limY - 8, "32 核网关", { anchor: "end", size: 10, mono: true, fill: "var(--red-stroke)" });

      svg += sketchRect(70, 358, W - 140, 76, { seed: "tl-card", fill: tot > 32 ? "var(--red-fill)" : "var(--green-fill)", stroke: "var(--ink)", width: 2, shadow: true });
      svg += svgText(94, 384, `${(this.connQps / 1000).toFixed(0)}k/s 新连接 × ${this.sign}：握手 ${hs.toFixed(1)}核 + 记录层 ${rec.toFixed(1)}核 = ${tot.toFixed(1)}核`, { anchor: "start", size: 12, mono: true, weight: 700, fill: "var(--ink)" });
      svg += svgText(94, 410, tot > 32 ? `✗ 超 32 核网关：${this.sign} 低端口重连风暴可将网关重启 —— 换 ECDSA 或将 TLS 加密负从网关上移去` : `✓ 未超 32 核网关；把 conn QPS 拖过 40k 或换 RSA 看放进`, { anchor: "start", size: 11.5, weight: 700, fill: tot > 32 ? "var(--red-text)" : "var(--green-text)" });

      $("stage-host").innerHTML = wrapSvg(W, H, svg);
      setCaption(
        `非对称握手是特定的「每连接一次 CPU 密集」： ${(this.connQps / 1000).toFixed(0)}k/s × ${this.signUs()}us = ${hs.toFixed(1)} 核，加上 40Gbps AEAD 的 ${rec.toFixed(1)} 核。RSA 在重连风暴下总核 ${tot.toFixed(1)}/32，ECDSA P-256 是 35us 的秘密。拖连接与签名算法看风暴。`,
        tot > 32
      );
      setPlaybackUI(0, 0, false);
      $("stage-title").textContent = "TLS 握手风暴：CPU 从哪里来";
      $("stage-subtitle").textContent = "非对称签名每秒一次频繁，AEAD 1.2 cpb 不是唯一项；算法选型差 12 倍 CPU";
      $("stage-header-extra").innerHTML = `<span class="stamp-badge" style="color:${tot > 32 ? "var(--red-stroke)" : "var(--green-stroke)"}">${tot.toFixed(1)}核</span>`;

      $("invariant-panel").innerHTML = renderStatusCard(
        tot > 32 ? "violated" : "ok",
        "TLS 网关 CPU",
        `${tot.toFixed(1)} / 32 核`,
        [
          { label: "新连接", val: `${(this.connQps / 1000).toFixed(0)}k/s`, cls: "blue" },
          { label: "算法", val: this.sign, cls: "purple" },
          { label: "握手核", val: `${hs.toFixed(1)}`, cls: hs > 16 ? "red" : "amber" },
          { label: "记录核", val: `${rec.toFixed(1)}`, cls: "blue" },
        ]
      );

      $("controls-panel").innerHTML = `
        <div class="panel-heading"><span>TLS 选型</span></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>新建连接 = <strong>${(this.connQps / 1000).toFixed(0)}k</strong>/s</span></div>
          <input class="ctrl-slider" type="range" min="1000" max="100000" step="1000" value="${this.connQps}" data-tl="connQps" /></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>签名算法</span></div>
          <div class="seg-control">
            <button class="seg-btn ${this.sign === "ecdsa" ? "active green-active" : ""}" data-tl-m="ecdsa" type="button">ECDSA P-256 35us</button>
            <button class="seg-btn ${this.sign === "rsa2048" ? "active amber-active" : ""}" data-tl-m="rsa2048" type="button">RSA-2048 450us</button>
            <button class="seg-btn ${this.sign === "rsa4096" ? "active red-active" : ""}" data-tl-m="rsa4096" type="button">RSA-4096 1800us</button>
          </div>
        </div>
      `;

      $("explainer-panel").innerHTML = renderExplainer(
        "为什么 ECDSA 是 TLS 网关的救星？",
        `<p>TLS 服务器不只是后 crypt 发送：每次新连接的握手都得为证书签名（服务器 authenticate）。RSA-2048 每次要 450us 模幂，ECDSA P-256 只要 35us——12× 差。记录层 AEAD 1.2cpb 是恒成的 1.5 核左右，风暴来时「重新连接次数×每握手成」变成主毛。</p>
         <ul>
           <li><strong>本案</strong>：10k 新连接/s × RSA-2048 = 4.5核握手； ×RSA-4096 = 18核； ×ECDSA P-256 = 0.35核——还远比不上 AEAD 1.5 核。</li>
           <li><strong>重连风暴</strong>：80k/s × RSA-4096 = 144核，超任何边缘机器；RSA-2048 36核、ECDSA 2.8 核。</li>
           <li><strong>联合对策</strong>：Session ticket / TLS1.3 PSK / PSK 续连 + 证书换 ECDSA；接上游或硬件offload。</li>
         </ul>`,
        "../02-tls-mtls-handshake/",
        "SEC-02 TLS/mTLS 握手"
      );

      $("controls-panel").querySelectorAll("[data-tl]").forEach((el) => {
        if (el.dataset.tl) el.oninput = () => { this[el.dataset.tl] = Number(el.value); this.render(); };
      });
      $("controls-panel").querySelectorAll("[data-tl-m]").forEach((b) => {
        b.onclick = () => { this.sign = b.dataset.tlM; this.render(); };
      });
      if (tot > 32) awardBadge("tls_storm");
    },
    next() {}, prev() {}, seek() {},
    reset() { stopPlayback(); this.connQps = 10000; this.sign = "ecdsa"; this.throughputGbps = 40; this.render(); },
  };

  /* =========================================================================
     TAB 2: 证书轮换窗口（calc/04 model1 renewal window ladder）
     ========================================================================= */

  const tabCert = {
    lifeH: 2160, retryH: 6, skewMin: 5, leftFrac: 1 / 3,
    renewAtH() { return this.lifeH * (1 - this.leftFrac); },
    marginH() { return Math.max(0, this.lifeH * this.leftFrac - this.skewMin / 60); },
    retries() { return Math.floor(this.marginH() / this.retryH); },
    render() {
      const W = 780, H = 440;
      let svg = "";
      const tiers = [
        { name: "200 天证", h: 4800 }, { name: "100 天", h: 2400 }, { name: "90 天", h: 2160 },
        { name: "47 天", h: 1128 }, { name: "160 小时", h: 160 },
      ];
      const x0 = 96, x1 = W - 40, yB = 320;
      const bw = (x1 - x0) / tiers.length / 1.7;
      svg += sketchLine(x0, yB, x1, yB, { seed: "ct-ax", stroke: "var(--ink)", width: 2, single: true });

      tiers.forEach((t, i) => {
        const x = x0 + i * ((x1 - x0) / tiers.length) + 8;
        const hpx = (t.h / 5000) * 200;
        const margin = t.h * this.leftFrac - this.skewMin / 60;
        const retry = Math.floor(Math.max(0, margin) / this.retryH);
        const active = Math.abs(t.h - this.lifeH) < 1;
        const tone = retry < 2 ? "red" : retry < 8 ? "amber" : "green";
        svg += sketchRect(x, yB - hpx, bw, hpx, { seed: `ct-b-${i}`, fill: active ? toneVar(tone, "fill") : "var(--paper-card)", stroke: toneVar(tone, "stroke"), width: active ? 3 : 2 });
        svg += svgText(x + bw / 2, yB - hpx - 8, `${t.h}h`, { size: 11, mono: true, weight: 700, fill: toneVar(tone, "text") });
        svg += svgText(x + bw / 2, yB + 16, t.name, { size: 10, weight: 700, fill: active ? "var(--ink)" : "var(--ink-muted)" });
        svg += svgText(x + bw / 2, yB + 34, `${retry} 次重试`, { size: 9, mono: true, fill: toneVar(tone, "text") });
      });

      svg += sketchRect(70, 358, W - 140, 74, { seed: "ct-card", fill: this.retries() < 2 ? "var(--red-fill)" : "var(--green-fill)", stroke: "var(--ink)", width: 2, shadow: true });
      svg += svgText(94, 384, `${this.lifeH}h 证·占 1/3 净余量：renew 点 ${this.renewAtH().toFixed(0)}h、净余量 ${this.marginH().toFixed(0)}h、6h 重试 ${this.retries()} 次`, { anchor: "start", size: 12, mono: true, weight: 700, fill: "var(--ink)" });
      svg += svgText(94, 410, this.retries() < 2 ? `✗ 证书从 90 天压到 47 天/160h：轮换窗口䎿紧，时钟塋 ${this.skewMin}min 就能吃掉全部余量；自动化是唯一出路` : `✓ 净余量 ${this.marginH().toFixed(0)}h 还能接受 ${this.retries()} 次 6h 重试；把证书寿命压到 160h 看轮换自动化变必须`, { anchor: "start", size: 11.5, weight: 700, fill: this.retries() < 2 ? "var(--red-text)" : "var(--green-text)" });

      $("stage-host").innerHTML = wrapSvg(W, H, svg);
      setCaption(
        `证书轮换有效窗 = 寿命 × 续期前余量 - 时钟偏差：${this.lifeH}h 证寿命 → 净余量 ${this.marginH().toFixed(0)}h、6h 重试只有 ${this.retries()} 次可接。把寿命拖到 160h 看自动化变成必须。`,
        this.retries() < 2
      );
      setPlaybackUI(0, 0, false);
      $("stage-title").textContent = "证书轮换：寿命变短变成自动化";
      $("stage-subtitle").textContent = "寿命被推到 47天/160h，轮换窗里的净余量与重试次数决定自动化是不是必须";
      $("stage-header-extra").innerHTML = `<span class="stamp-badge" style="color:${this.retries() < 2 ? "var(--red-stroke)" : "var(--green-stroke)"}">${this.retries()} 次重试</span>`;

      $("invariant-panel").innerHTML = renderStatusCard(
        this.retries() < 2 ? "violated" : "ok",
        "证书轮换",
        `净余量 ${this.marginH().toFixed(0)}h`,
        [
          { label: "死期寿命", val: `${this.lifeH}h`, cls: "blue" },
          { label: "renew 位置", val: `${this.renewAtH().toFixed(0)}h`, cls: "amber" },
          { label: "净余量", val: `${this.marginH().toFixed(0)}h`, cls: this.retries() < 2 ? "red" : "green" },
          { label: "6h 重试", val: `${this.retries()} 次`, cls: this.retries() < 2 ? "red" : "green" },
        ]
      );

      $("controls-panel").innerHTML = `
        <div class="panel-heading"><span>证书与偏差</span></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>证书寿命 = <strong>${this.lifeH}</strong> h（4800=200天、2160=90天、160=160h）</span></div>
          <input class="ctrl-slider" type="range" min="160" max="4800" step="40" value="${this.lifeH}" data-ct="lifeH" /></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>重试间隔 = ${this.retryH}h · 时钟塋 ${this.skewMin}min</span></div>
          <input class="ctrl-slider" type="range" min="1" max="12" step="1" value="${this.retryH}" data-ct="retryH" />
          <input class="ctrl-slider" type="range" min="1" max="30" step="1" value="${this.skewMin}" data-ct="skewMin" /></div>
      `;

      $("explainer-panel").innerHTML = renderExplainer(
        "为什么「47 天的证」就不能手动轮换了？",
        `<p>证书签发干多是「到期前做续期」。净余量 = 寿命 × （已过时间余量） - 客户端时钟偏差，能接受的 6h 间隔重试次数决定「自动化水平够不够」。</p>
         <ul>
           <li><strong>Ladder</strong>：200 天证可接受 266 次 6h 重试；90 天证 119 次；47 天证 61 次； 160h 证 8 次——重试窗口不递FUHANGHE。</li>
           <li><strong>SC-081v3</strong>：2026→2029 证书寿命上限从 200 天压到 47 天；Let's Encrypt 已经出 160h 短期证 + 免 OCSP。手动轮换在这样的寿命下变成不可能。</li>
           <li><strong>必读</strong>：ACME automation、cert-manager rotation window、Vault PKI；监控 renew 成功率与「跨群统一可信 CA」。</li>
         </ul>`,
        "../04-cert-rotation-outages/",
        "SEC-04 证书轮换与事故"
      );

      $("controls-panel").querySelectorAll("[data-ct]").forEach((el) => {
        el.oninput = () => { this[el.dataset.ct] = Number(el.value); this.render(); };
      });
      if (this.lifeH <= 160) awardBadge("short_cert");
    },
    next() {}, prev() {}, seek() {},
    reset() { stopPlayback(); this.lifeH = 2160; this.retryH = 6; this.skewMin = 5; this.leftFrac = 1 / 3; this.render(); },
  };

  /* =========================================================================
     TAB 3: OCSP 硬失败风暴（calc/03 model1 stapling storm + hard fail）
     ========================================================================= */

  const tabOcsp = {
    staple: 99.5, handshakeQps: 200000, edgeNodes: 500, certsPerNode: 200, refreshS: 3600,
    leak() { return this.handshakeQps * (1 - this.staple / 100); },
    ref() { return (this.edgeNodes * this.certsPerNode) / this.refreshS; },
    tot() { return this.leak() + this.ref(); },
    render() {
      const W = 780, H = 440;
      let svg = "";
      const staples = [100, 99.5, 95, 0];
      const rows = staples.map((h) => ({
        label: h === 100 ? "Stapling 全命中" : h === 0 ? "无 Stapling" : `Stapling ${h}%命中`,
        leak: this.handshakeQps * (1 - h / 100),
        ref: this.ref(),
        active: Math.abs(h - this.staple) < 0.01,
      }));
      const x0 = 96, x1 = W - 40, yB = 320;
      const bw = (x1 - x0) / rows.length / 1.6;
      const maxV = this.handshakeQps;
      rows.forEach((r, i) => {
        const x = x0 + i * ((x1 - x0) / rows.length) + 8;
        const h = (Math.log10(r.leak + r.ref + 1) / Math.log10(maxV)) * 200;
        const tone = r.leak > 5000 ? "red" : r.leak > 500 ? "amber" : "green";
        svg += sketchRect(x, yB - h, bw, h, { seed: `oc-${i}`, fill: r.active ? toneVar(tone, "fill") : "var(--paper-card)", stroke: toneVar(tone, "stroke"), width: r.active ? 3 : 2 });
        svg += svgText(x + bw / 2, yB - h - 8, `${((r.leak + r.ref) / 1000).toFixed(1)}K`, { size: 11, mono: true, weight: 700, fill: toneVar(tone, "text") });
        svg += svgText(x + bw / 2, yB + 16, r.label, { size: 9.5, weight: 700, fill: r.active ? "var(--ink)" : "var(--ink-muted)" });
      });

      const leakN = this.leak(), totN = this.tot();
      svg += sketchRect(70, 358, W - 140, 74, { seed: "oc-card", fill: leakN > 5000 ? "var(--red-fill)" : "var(--green-fill)", stroke: "var(--ink)", width: 2, shadow: true });
      svg += svgText(94, 384, `Stapling 命中 ${this.staple}%：漏装订穿透 ${(leakN / 1000).toFixed(1)}K/s + 刷新 ${(this.ref()).toFixed(2)}/s = 源站 ${(totN / 1000).toFixed(1)}K/s`, { anchor: "start", size: 12, mono: true, weight: 700, fill: "var(--ink)" });
      svg += svgText(94, 410, this.staple === 0 ? `✗ 没启用 Stapling：每个握手都回源一次 = ${(totN / 1000).toFixed(1)}K QPS 直埋 OCCP responder` : `Stapling 命中每降 0.5%：源站多 ~${((leakN - this.ref()) / 1000).toFixed(1)}K QPS——接收穿透率改化源站负载的复利`, { anchor: "start", size: 11.5, weight: 700, fill: leakN > 5000 ? "var(--red-text)" : "var(--green-text)" });

      $("stage-host").innerHTML = wrapSvg(W, H, svg);
      setCaption(
        `Stapling 命中率 ${this.staple}%：源站负载 = 握手 × miss% + 500 node × 200 cert / 3600s 刷新。漏 0.5% 就把源站从 ${(this.ref()).toFixed(2)}/s 推到 ${(totN / 1000).toFixed(1)}K/s。启用 Stapling 与否是 4 个数量级源站负载的差距。`,
        this.staple === 0
      );
      setPlaybackUI(0, 0, false);
      $("stage-title").textContent = "OCSP Stapling：0.5% miss 的原则大后果";
      $("stage-subtitle").textContent = "漏装订穿透穿透穿透穿透——中途丢掉 Stapling 就是丢掉源站的可可性";
      $("stage-header-extra").innerHTML = `<span class="stamp-badge" style="color:${leakN > 5000 ? "var(--red-stroke)" : "var(--green-stroke)"}">${(totN / 1000).toFixed(1)}K/s</span>`;

      $("invariant-panel").innerHTML = renderStatusCard(
        leakN > 5000 ? "violated" : "ok",
        "OCSP 源站水位",
        `${(totN / 1000).toFixed(1)}K/s`,
        [
          { label: "Stapling 命中", val: `${this.staple}%`, cls: "blue" },
          { label: "穿透", val: `${(leakN / 1000).toFixed(1)}K/s`, cls: "red" },
          { label: "Staple 刷新", val: `${(this.ref()).toFixed(2)}/s`, cls: "green" },
          { label: "源站总", val: `${(totN / 1000).toFixed(1)}K/s`, cls: leakN > 5000 ? "red" : "green" },
        ]
      );

      $("controls-panel").innerHTML = `
        <div class="panel-heading"><span>Stapling 覆盖</span></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>握手 = ${(this.handshakeQps / 1000).toFixed(0)}K/s · 节点 ${this.edgeNodes} × 证书 ${this.certsPerNode} · 刷新 ${this.refreshS}s</span></div></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>Stapling 命中率 = <strong>${this.staple}%</strong>（0=未启用）</span></div>
          <input class="ctrl-slider" type="range" min="0" max="100" step="0.1" value="${this.staple}" data-oc="staple" /></div>
      `;

      $("explainer-panel").innerHTML = renderExplainer(
        "为什么「Stapling 启用 99.5%」还是能让源站冲掺？",
        `<p>OCSP Stapling 让服务器在 TLS 握手时把已签名的 OCSP 响应一并送出，客户端不用额外打源站；一旦断站点不 Stapling/缓存过期/穿透，客户端的「直接直连回源」量会硬乘以「握手×miss%」。</p>
         <ul>
           <li><strong>本案</strong>：命中 100% 源站只看 Staple 刷新 27.8 QPS；命中 99.5% → 1000 QPS；命中 95% → 10K QPS；不启用 Stapling → 200K QPS 直卖 OCCP responder。</li>
           <li><strong>硬失败</strong>：客户端的 OCSP 战略站不可达默认 soft-fail；「must-staple」hard-fail 会把「OCSP responder 掉」变成「你的整个服务掉」。</li>
           <li><strong>口径</strong>：Stapling 命中率 必须 ≥99.5%，并叠加多层本地缓存；硬失败只在内部且你能控制源站时才启用</li>
         </ul>`,
        "../03-pki-ca-revocation/",
        "SEC-03 PKI、CA 与吊销"
      );

      $("controls-panel").querySelectorAll("[data-oc]").forEach((el) => {
        el.oninput = () => { this[el.dataset.oc] = Number(el.value); this.render(); };
      });
      if (this.staple < 50 && this.staple > 0) awardBadge("ocsp_storm");
    },
    next() {}, prev() {}, seek() {},
    reset() { stopPlayback(); this.staple = 99.5; this.handshakeQps = 200000; this.edgeNodes = 500; this.certsPerNode = 200; this.refreshS = 3600; this.render(); },
  };

  /* =========================================================================
     TAB 4: JWT TTL 与缓存权衡（calc/06 model1 jwt ttl tradeoff）
     ========================================================================= */

  const tabJwt = {
    ttl: 300, users: 300000, reqQps: 150000, nodes: 200, jwksTtl: 600,
    meanExp() { return this.ttl / 2; },
    refreshQps() { return this.users / this.ttl; },
    idpQps() { return this.refreshQps() + this.nodes / this.jwksTtl; },
    reduction() { return this.reqQps / this.idpQps(); },
    render() {
      const W = 780, H = 440;
      let svg = "";
      const x0 = 96, x1 = W - 40, yBot = 330, yTop = 80;
      const xOf = (t) => x0 + (t / 3600) * (x1 - x0);
      svg += sketchLine(x0, yBot, x1, yBot, { seed: "jw-ax", stroke: "var(--ink)", width: 2, single: true });
      svg += svgText(x1, yBot + 20, "TTL (s) →", { anchor: "end", size: 11, mono: true, fill: "var(--ink-muted)" });
      svg += sketchLine(x0, yBot, x0, yTop, { seed: "jw-ay", stroke: "var(--ink)", width: 2, single: true });
      svg += svgText(x0 - 8, yTop - 4, "IdP QPS vs 曝蜜窗口", { anchor: "end", size: 10, mono: true, fill: "var(--ink-muted)" });

      // exposure window curve (increases with TTL)
      let prev = null;
      for (let t = 60; t <= 3600; t += 60) {
        const exp = t / 2;
        const px = xOf(t), py = yBot - (exp / 1800) * (yBot - yTop);
        if (prev) svg += sketchLine(prev[0], prev[1], px, py, { seed: `jw-e-${t}`, stroke: "var(--red-stroke)", width: 2.6, single: true });
        prev = [px, py];
      }
      svg += svgText(xOf(3300), yBot - (1500 / 1800) * (yBot - yTop), "暴露窗口 s", { anchor: "start", size: 10.5, mono: true, fill: "var(--red-stroke)" });

      // IdP QPS curve (decreases)
      const maxIdp = this.users / 60 + this.nodes / this.jwksTtl;
      prev = null;
      for (let t = 60; t <= 3600; t += 60) {
        const q = this.users / t + this.nodes / this.jwksTtl;
        const px = xOf(t), py = yBot - (q / maxIdp) * (yBot - yTop) * 0.9;
        if (prev) svg += sketchLine(prev[0], prev[1], px, py, { seed: `jw-q-${t}`, stroke: "var(--green-stroke)", width: 2.6, single: true });
        prev = [px, py];
      }
      svg += svgText(xOf(3100), yBot - ((this.users / 3000) / maxIdp) * (yBot - yTop) * 0.9 - 16, "IdP QPS（token刷新 + JWKS cache）", { anchor: "start", size: 10.5, mono: true, fill: "var(--green-stroke)" });

      // marker
      const mx = xOf(this.ttl);
      svg += sketchLine(mx, yTop, mx, yBot, { seed: "jw-mk", stroke: "var(--blue-stroke)", width: 2, dashed: "6 4", single: true });
      svg += sketchCircle(mx, yBot - (this.meanExp() / 1800) * (yBot - yTop), 8, { seed: "jw-cm1", fill: "var(--red-fill)", stroke: "var(--red-stroke)", width: 2.4 });
      svg += sketchCircle(mx, yBot - (this.idpQps() / maxIdp) * (yBot - yTop) * 0.9, 8, { seed: "jw-cm2", fill: "var(--green-fill)", stroke: "var(--green-stroke)", width: 2.4 });
      svg += svgText(mx + 10, yBot - (this.meanExp() / 1800) * (yBot - yTop), `暴露 ${this.meanExp()}s`, { anchor: "start", size: 10.5, mono: true, weight: 700, fill: "var(--red-stroke)" });

      svg += sketchRect(70, 358, W - 140, 72, { seed: "jw-card", fill: "var(--green-fill)", stroke: "var(--green-stroke)", width: 2, shadow: true });
      svg += svgText(94, 384, `TTL=${this.ttl}s：暴露窗 ${this.meanExp()}s · IdP ${this.idpQps().toFixed(0)}/s · 降载 vs introspection ×${this.reduction().toFixed(0)}`, { anchor: "start", size: 12, mono: true, weight: 700, fill: "var(--ink)" });
      svg += svgText(94, 410, `TTL 拉高→暴露窗拉长但刷新频率低；TTL 拉低→暴露窗短但刷新 QPS 上涨——典型对换曲线`, { anchor: "start", size: 11, weight: 700, fill: "var(--green-text)" });

      $("stage-host").innerHTML = wrapSvg(W, H, svg);
      setCaption(
        `TTL=${this.ttl}s：平均暴露窗口 ${this.meanExp()}s、IdP 刷新+JWKS 缓存 ${this.idpQps().toFixed(0)}/s、比逐请求 introspection 降载 ×${this.reduction().toFixed(0)}。TTL 不是「越短越安全」，是「安全拉长刷新 QPS」的曲线。`,
        false
      );
      setPlaybackUI(0, 0, false);
      $("stage-title").textContent = "JWT TTL：安全与负载的对换曲线";
      $("stage-subtitle").textContent = "TTL ↕ 平均暴露窗口 ↕ IdP QPS——不是「越短越安全」，而是二者取均值最优点";
      $("stage-header-extra").innerHTML = `<span class="stamp-badge" style="color:var(--green-stroke)">×${this.reduction().toFixed(0)}</span>`;

      $("invariant-panel").innerHTML = renderStatusCard(
        "ok", "Token 轮换",
        `TTL ${this.ttl}s`,
        [
          { label: "TTL", val: `${this.ttl}s`, cls: "blue" },
          { label: "平均暴露窗", val: `${this.meanExp()}s`, cls: "red" },
          { label: "IdP QPS", val: `${this.idpQps().toFixed(0)}`, cls: "green" },
          { label: "降载", val: `×${this.reduction().toFixed(0)}`, cls: "green" },
        ]
      );

      $("controls-panel").innerHTML = `
        <div class="panel-heading"><span>Token 参数</span></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>TTL = <strong>${this.ttl}</strong> s（60-3600）</span></div>
          <input class="ctrl-slider" type="range" min="60" max="3600" step="60" value="${this.ttl}" data-jw="ttl" /></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>活跃用户 = ${(this.users / 1000).toFixed(0)}K · JWKS TTL = ${this.jwksTtl}s</span></div></div>
      `;

      $("explainer-panel").innerHTML = renderExplainer(
        "为什么 JWT 不能「拼命压 TTL」？",
        `<p>JWT 的无状态意味着一旦签发，在 TTL 内都无法真正吊销——业务只能通过「短 TTL」换取「安全的平均暴露时间」。但 TTL 越低，/token 刷新 QPS 就越高，IdP 控制面负载与尾延迟都在涨。</p>
         <ul>
           <li><strong>对换</strong>：TTL=60s 暴露窗 30s、刷新 5000/s + JWKS 0.33 = 5000/s；TTL=900s 暴露窗 450s、刷新 333/s；减少 15× IdP 负载。</li>
           <li><strong>如何选好</strong>：TTL -standingIdP 容量的 80% 下选最长；不要走反级超边（太长暴露、太短超出问题）。</li>
           <li><strong>现代改善</strong>：<code>refresh token + rotation</code>、DPoP 绑定、<code>backchannel logout</code> 把「不动中频撤退」变成可能。</li>
         </ul>`,
        "../06-authn-oidc-token/",
        "SEC-06 认证、OIDC 与 Token"
      );

      $("controls-panel").querySelectorAll("[data-jw]").forEach((el) => {
        el.oninput = () => { this[el.dataset.jw] = Number(el.value); this.render(); };
      });
      if (this.reduction() > 30) awardBadge("jwt_tradeoff");
    },
    next() {}, prev() {}, seek() {},
    reset() { stopPlayback(); this.ttl = 300; this.users = 300000; this.reqQps = 150000; this.nodes = 200; this.jwksTtl = 600; this.render(); },
  };

  /* =========================================================================
     TAB 5: KMS 包络加密成本（calc/05 model1 dek cache scenarios）
     ========================================================================= */

  const tabKms = {
    scenario: 1, // 0..4
    ops: 500000, pods: 4000, ttl: 300, quota: 1500, goroutines: 50,
    scenarios() {
      return [
        { label: "无 DEK 缓存直调", qps: this.ops },
        { label: `本地 300s 缓存稳态`, qps: Math.min(this.ops, this.pods / this.ttl) },
        { label: "全量 2s 同步冷启动 + singleflight", qps: this.pods / 2 },
        { label: "全量 2s 同步冷启动 ×50 协程", qps: (this.pods / 2) * this.goroutines },
        { label: "60s 随机抖动冷启动", qps: this.pods / 60 },
      ];
    },
    render() {
      const W = 780, H = 440;
      let svg = "";
      const rows = this.scenarios();
      const x0 = 96, x1 = W - 40, yB = 320;
      const bw = (x1 - x0) / rows.length / 1.7;
      svg += sketchLine(x0, yB, x1, yB, { seed: "km-ax", stroke: "var(--ink)", width: 2, single: true });

      const quota = this.quota;
      const qy = yB - (Math.log10(quota) / Math.log10(this.ops)) * 220;
      svg += sketchLine(x0, qy, x1, qy, { seed: "km-q", stroke: "var(--red-stroke)", width: 2, dashed: "6 4", single: true });
      svg += svgText(x1, qy - 8, `KMS quota ${quota} QPS`, { anchor: "end", size: 10, mono: true, fill: "var(--red-stroke)" });

      rows.forEach((r, i) => {
        const x = x0 + i * ((x1 - x0) / rows.length) + 8;
        const h = (Math.log10(Math.max(0.01, r.qps) + 1) / Math.log10(this.ops)) * 220;
        const over = r.qps > quota;
        const active = i === this.scenario;
        svg += sketchRect(x, yB - h, bw, h, { seed: `km-${i}`, fill: active ? (over ? "var(--red-fill)" : "var(--green-fill)") : "var(--paper-card)", stroke: over ? "var(--red-stroke)" : "var(--green-stroke)", width: active ? 3 : 2 });
        svg += svgText(x + bw / 2, yB - h - 8, r.qps >= 1000 ? `${(r.qps / 1000).toFixed(1)}K` : `${r.qps.toFixed(0)}`, { size: 10, mono: true, weight: 700, fill: over ? "var(--red-text)" : "var(--green-text)" });
        svg += svgText(x + bw / 2, yB + 16, r.label, { size: 8, weight: 700, fill: active ? "var(--ink)" : "var(--ink-muted)" });
        svg += `<g class="svg-clickable" data-km-m="${i}"><rect x="${x - 4}" y="40" width="${bw + 8}" height="${yB - 40}" fill="transparent"/></g>`;
      });

      const cur = rows[this.scenario];
      const red = this.ops / cur.qps;
      svg += sketchRect(70, 356, W - 140, 76, { seed: "km-card", fill: cur.qps > quota ? "var(--red-fill)" : "var(--green-fill)", stroke: "var(--ink)", width: 2, shadow: true });
      svg += svgText(94, 382, `${cur.label}：KMS ${(cur.qps).toFixed(0)} QPS（vs 直调减少 ×${red.toFixed(0)}），quota 占 ${(cur.qps / quota * 100).toFixed(0)}%`, { anchor: "start", size: 12, mono: true, weight: 700, fill: "var(--ink)" });
      svg += svgText(94, 408, cur.qps > quota ? "✗ 超 KMS quota：DEK 缓存 + 冷启动抖动都要兜防，尤其是 4000 pods 同时冷启动 + 协程无 singleflight" : `✓ 稳态未冲 quota；不同抽样冷启动的命中率才是关键风险`, { anchor: "start", size: 11.5, weight: 700, fill: cur.qps > quota ? "var(--red-text)" : "var(--green-text)" });

      $("stage-host").innerHTML = wrapSvg(W, H, svg);
      setCaption(
        `包络加密下：${this.ops.toLocaleString()} crypto/s 直调 KMS 不可能，本地 DEK 缓存 300s 稳态只要 ${this.pods / this.ttl} QPS。冷启动是风险源——${this.pods} pods 一旦同时慌恐刷冷启动会冲 ${this.quota} quota。点不同情况看。`,
        cur.qps > quota
      );
      setPlaybackUI(0, 0, false);
      $("stage-title").textContent = "KMS 水位：DEK 缓存与冷启动";
      $("stage-subtitle").textContent = "DEK 本地缓存把每天请求从 O(1) 压到 O(1/TTL)——冷启动才是真正的风险";
      $("stage-header-extra").innerHTML = `<span class="stamp-badge" style="color:${cur.qps > quota ? "var(--red-stroke)" : "var(--green-stroke)"}">${(cur.qps).toFixed(0)}/s</span>`;

      $("invariant-panel").innerHTML = renderStatusCard(
        cur.qps > quota ? "violated" : "ok",
        "KMS 水位",
        `${(cur.qps).toFixed(0)} QPS`,
        [
          { label: "场景", val: cur.label, cls: "blue" },
          { label: "vs 直调", val: `×${red.toFixed(0)} 减少`, cls: "green" },
          { label: "quota 水位", val: `${(cur.qps / quota * 100).toFixed(0)}%`, cls: cur.qps > quota ? "red" : "green" },
          { label: "超 quota", val: cur.qps > quota ? "是" : "否", cls: cur.qps > quota ? "red" : "green" },
        ]
      );

      $("controls-panel").innerHTML = `
        <div class="panel-heading"><span>包络加密</span></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>业务 crypto = ${(this.ops / 1000).toFixed(0)}K/s · Pods = ${this.pods} · KMS quota = ${this.quota}/s</span></div></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>DEK TTL = ${this.ttl}s · 每 pod ${this.goroutines} 协程冷启动 ×</span></div></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>点柱状切换五种缓存/冷启动场景</span></div></div>
      `;

      $("explainer-panel").innerHTML = renderExplainer(
        "为什么 KMS 的「定量」是靠客户端国务来守的？",
        `<p>包络加密（envelope encryption）是数据平面用本地 DEK、控制面用 KMS。DEK 本地缓存把整个 KMS 定选变成「Pods/TTL」级别——几 QPS 就能起来。但四种冷启动场景能瞬间把水位叫量你。</p>
         <ul>
           <li><strong>本案</strong>：500K crypto/s 直调 = 500K KMS QPS（超 quota 333×）；DEK 300s 缓存稳态 = 13QPS；4K pods 2s 同步冷启动 + singleflight = 2000QPS（超 33%）；×50 协程无 singleflight = 100K QPS；60s 抖动 = 67QPS。</li>
           <li><strong>舍捆</strong>：客户端 DEK 缓存 + 按下部随机抖动 + singleflight 是守住 KMS quota 的三件套。</li>
           <li><strong>后期</strong>：KEK rotation 重包 DEK 是 control plane 稳态微调，不动数据面。</li>
         </ul>`,
        "../05-kms-hsm-envelope/",
        "SEC-05 KMS/HSM 与包络加密"
      );

      $("stage-host").querySelectorAll("[data-km-m]").forEach((g) => {
        g.onclick = () => { this.scenario = Number(g.dataset.kmM); this.render(); };
      });
      if (cur.qps > quota * 10) awardBadge("kms_storm");
    },
    next() { this.scenario = (this.scenario + 1) % 5; this.render(); },
    prev() { this.scenario = (this.scenario - 1 + 5) % 5; this.render(); },
    seek(i) { this.scenario = i % 5; this.render(); },
    reset() { stopPlayback(); this.scenario = 1; this.render(); },
  };

  /* =========================================================================
     TAB 6: RBAC 组合爆炸（calc/08 model1 rbac explosion）
     ========================================================================= */

  const tabRbac = {
    jobs: 8, envs: 3, regions: 5, projects: 200, abacRules: 15,
    roles() { return this.jobs * this.envs * this.regions * this.projects; },
    render() {
      const W = 780, H = 440;
      let svg = "";
      const roles = this.roles();

      const lanes = [
        { label: `${this.jobs} 职组 × ${this.envs} env × ${this.regions} region × ${this.projects} project`, v: roles, tone: "red", note: `${roles.toLocaleString()} 角色` },
        { label: `ABAC 参数化`, v: this.abacRules, tone: "green", note: `${this.abacRules} 规则` },
      ];
      const x0 = 96, x1 = W - 40, yB = 330;
      lanes.forEach((l, i) => {
        const y = 90 + i * 120;
        const h = Math.max(20, (Math.log10(l.v) / Math.log10(roles)) * 60);
        svg += sketchRect(70, y, 560, h, { seed: `rb-${i}`, fill: toneVar(l.tone, "fill"), stroke: toneVar(l.tone, "stroke"), width: 2, shadow: i === 1 });
        svg += svgText(94, y + h / 2 + 6, l.label, { anchor: "start", size: 11, weight: 700, fill: "var(--ink)" });
        svg += svgText(610, y + h / 2 + 6, `${l.v.toLocaleString()}`, { anchor: "end", size: 14, mono: true, weight: 700, fill: toneVar(l.tone, "text") });
      });

      const comp = roles / this.abacRules;
      svg += sketchRect(70, 348, W - 140, 84, { seed: "rb-card", fill: "var(--green-fill)", stroke: "var(--green-stroke)", width: 2, shadow: true });
      svg += svgText(94, 376, `静态 RBAC 展开到 ${roles.toLocaleString()} 角色；ABAC 改成 ${this.abacRules} 条参数化规则——压缩 ×${comp.toFixed(0)}`, { anchor: "start", size: 12, weight: 700, fill: "var(--ink)" });
      svg += svgText(94, 404, `RBAC 的错不是「不够」，是「错用正交维度当角色」——权利维度应该出 ABAC 属性，不是角色名`, { anchor: "start", size: 11, fill: "var(--ink-muted)" });
      svg += svgText(94, 426, `配合 90d 遥测裁剪：近期活跃 action 从 320 → 14，攻击面再降 95.6%`, { anchor: "start", size: 11, mono: true, fill: "var(--blue-text)" });

      $("stage-host").innerHTML = wrapSvg(W, H, svg);
      setCaption(
        `权限错配经典失类：把「职组 × env × region × project」四个正交维度当笛卡尔积当角色 → ${roles.toLocaleString()} 个静态 RBAC 角色，根本管不住。ABAC 改成「规则 + 属性」就能压到 ${this.abacRules} 条。拖维度看角色数怎么爆。`,
        false
      );
      setPlaybackUI(0, 0, false);
      $("stage-title").textContent = "RBAC 组合爆炸：权限的维度管理";
      $("stage-subtitle").textContent = "错用正交维度当角色名 → 静态角色数爆炸；ABAC 规则 × 属性是运营型权限";
      $("stage-header-extra").innerHTML = `<span class="stamp-badge" style="color:${roles > 10000 ? "var(--red-stroke)" : "var(--green-stroke)"}">${roles.toLocaleString()}</span>`;

      $("invariant-panel").innerHTML = renderStatusCard(
        roles > 10000 ? "warn" : "ok",
        "权限规模",
        `${roles.toLocaleString()} 角色`,
        [
          { label: "职组 × env", val: `${this.jobs} × ${this.envs}`, cls: "blue" },
          { label: "region × project", val: `${this.regions} × ${this.projects}`, cls: "purple" },
          { label: "静态角色数", val: `${roles.toLocaleString()}`, cls: "red" },
          { label: "ABAC 规则", val: `${this.abacRules}`, cls: "green" },
        ]
      );

      $("controls-panel").innerHTML = `
        <div class="panel-heading"><span>权限维度</span></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>职组 = <strong>${this.jobs}</strong> · env = ${this.envs}</span></div>
          <input class="ctrl-slider" type="range" min="2" max="16" step="1" value="${this.jobs}" data-rb="jobs" /></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>region = ${this.regions} · project = <strong>${this.projects}</strong></span></div>
          <input class="ctrl-slider" type="range" min="50" max="500" step="25" value="${this.projects}" data-rb="projects" /></div>
      `;

      $("explainer-panel").innerHTML = renderExplainer(
        "为什么权限系统「动态成规模动不了」？",
        `<p>RBAC 把权限绑定在角色名上；当企业跨多环境/区域/项目，角色数 = 职组 × env × region × project 的笛卡尔积，每加一个维度就把管理任务指数级放倍。</p>
         <ul>
           <li><strong>本案</strong>：8 × 3 × 5 × 200 = 24K 个 RBAC 角色；连 200 个项目都管不过来，而且同 L4 只能 14 个近期实际调用（90d 遥测回查）。</li>
           <li><strong>ABAC</strong>：把「属性当作第一个类」（user.team、env、region、project_region、resource.owner），权限 = 条件表达式——几条规则就可以表达同等语义</li>
           <li><strong>遥测裁剪</strong>：90 天实际调用的权限集会自动比「批准」的小两个数量级；用使用率数据主动裁剪最小权限</li>
         </ul>`,
        "../08-iam-rbac-policy/",
        "SEC-08 IAM RBAC 与策略"
      );

      $("controls-panel").querySelectorAll("[data-rb]").forEach((el) => {
        el.oninput = () => { this[el.dataset.rb] = Number(el.value); this.render(); };
      });
      if (roles > 50000) awardBadge("rbac_boom");
    },
    next() {}, prev() {}, seek() {},
    reset() { stopPlayback(); this.jobs = 8; this.envs = 3; this.regions = 5; this.projects = 200; this.abacRules = 15; this.render(); },
  };

  /* =========================================================================
     TAB 7: 安全时间剧场
     ========================================================================= */

  const tabTheater = {
    sel: 1,
    items: [
      { icon: "🔑", name: "凭据熵", tab: 0, tone: "red", line: "字母表比长度贵" },
      { icon: "🔐", name: "TLS 握手风暴", tab: 1, tone: "amber", line: "算法选型决定 CPU" },
      { icon: "📜", name: "证书轮换", tab: 2, tone: "purple", line: "寿命变短必须自动化" },
      { icon: "🧾", name: "OCSP 穿透", tab: 3, tone: "blue", line: "Stapling 是源站盾牌" },
      { icon: "⏳", name: "JWT TTL", tab: 4, tone: "green", line: "安全 vs 负载对换" },
      { icon: "🧬", name: "KMS 包络", tab: 5, tone: "teal", line: "DEK 缓存定计划" },
      { icon: "🚪", name: "RBAC 爆", tab: 6, tone: "red", line: "正交维度的错用" },
    ],
    render() {
      const W = 780, H = 460;
      let svg = "";
      const x0 = 80, x1 = W - 60, y = 130;
      svg += sketchLine(x0, y, x1, y, { seed: "st-ax", stroke: "var(--ink)", width: 2.4, single: true });
      svg += sketchArrow(x1 - 20, y, x1, y, { seed: "st-ax-a", stroke: "var(--ink)", width: 2, single: true });
      this.items.forEach((it, i) => {
        const x = x0 + (i / (this.items.length - 1)) * (x1 - x0);
        const up = i % 2 === 0;
        const yy = up ? y - 40 : y + 40;
        const active = i === this.sel;
        svg += sketchLine(x, y, x, yy + (up ? 10 : -10), { seed: `st-t-${i}`, stroke: active ? toneVar(it.tone, "stroke") : "var(--paper-border)", width: active ? 2.6 : 1.6 });
        svg += sketchCircle(x, yy, active ? 17 : 12, { seed: `st-c-${i}`, fill: active ? toneVar(it.tone, "fill") : "var(--paper-card)", stroke: toneVar(it.tone, "stroke"), width: active ? 2.6 : 2, shadow: active });
        svg += svgText(x, yy + 3, it.icon, { size: active ? 14 : 11 });
        svg += `<g class="svg-clickable" data-st="${i}"><circle cx="${x}" cy="${yy}" r="22" fill="transparent"/></g>`;
        svg += svgText(x, yy + (up ? -24 : 24), it.name, { size: 10.5, weight: 700, fill: active ? toneVar(it.tone, "text") : "var(--ink-muted)" });
      });
      const m = this.items[this.sel];
      svg += sketchRect(80, 230, W - 160, 140, { seed: "st-card", fill: toneVar(m.tone, "fill"), stroke: toneVar(m.tone, "stroke"), width: 2.4, shadow: true });
      svg += svgText(W / 2, 268, `${m.icon} ${m.name}`, { size: 20, hand: true, weight: 800, fill: toneVar(m.tone, "text") });
      svg += svgText(W / 2, 300, m.line, { size: 13, fill: "var(--ink)" });
      svg += svgText(W / 2, 332, "点上方里程碑切换，或下方按钮直达对应实验", { size: 11.5, mono: true, fill: toneVar(m.tone, "stroke") });
      svg += `<g><rect x="${W / 2 - 190}" y="${H - 42}" width="380" height="30" rx="8" fill="var(--paper-card)" stroke="${toneVar(m.tone, "stroke")}" stroke-width="2"/>`;
      svg += svgText(W / 2, H - 22, "七个安全课题：熵、传输、身份、授权", { size: 12, weight: 700, fill: "var(--ink)" });
      svg += `</g>`;

      $("stage-host").innerHTML = wrapSvg(W, H, svg);
      setCaption(`选中「${m.name}」：${m.line}。`, "安全的问题不在「有没有加密」，而在「被默认假设藏起来的规模與与负载」。");
      setPlaybackUI(0, 0, false);
      $("stage-title").textContent = "SRE-Security 时间剧场：隐藏的负载與风险";
      $("stage-subtitle").textContent = "熵、手持、VKP、token、KMS、IAM——每个实验揭开一个被默认藏起来的行为";
      $("stage-header-extra").innerHTML = `<span class="stamp-badge" style="color:${toneVar(m.tone, "stroke")}">${m.name}</span>`;

      $("invariant-panel").innerHTML = renderStatusCard("ok", "安全主线", "7 个实验",
        [
          { label: "当前选中", val: m.name, cls: m.tone },
          { label: "主线", val: m.line, cls: "" },
          { label: "直达实验", val: `Tab ${m.tab + 1}`, cls: "blue" },
        ]
      );

      $("controls-panel").innerHTML = `
        <div class="panel-heading"><span>进入实验</span></div>
        <div class="ctrl-group"><div class="btn-row">
          <button class="action-btn" data-st-go="${m.tab}" type="button">打开「${esc(m.name)}」实验 →</button>
        </div></div>
        <div class="ctrl-group"><div class="ctrl-label"><span>点上方任一里程碑圆点切换选中</span></div></div>
      `;

      $("explainer-panel").innerHTML = renderExplainer(
        "为什么按「熵/传输/身份/授权」四路排？",
        `<p>SRE-Security 最动荡的事故是「看不见的规模與负载」：GPU 攻击吞吐还在涨、TLS 算选每月都在重载、证书寿命变短、OCSP Stapling 是源站盾、JWT TTL 是对换、KMS quota 靠 DEK 客户端、IAM 在正交维度下爆炸。这门课就是把这四路从默认摆到明面上。</p>
         <ul>
           <li><strong>熵</strong>：長与字母表决定穷举可行性；</li>
           <li><strong>传输</strong>：TLS 风暴、证书期、OCSP 穿透；</li>
           <li><strong>身份/秘钥</strong>：JWT TTL 对换 + KMS DEK 缓存 + RBAC 组合爆炸。</li>
         </ul>`,
        "../README/",
        "SRE-Security 全书地图"
      );

      $("stage-host").querySelectorAll("[data-st]").forEach((g) => { g.onclick = () => { this.sel = Number(g.dataset.st); this.render(); }; });
      $("controls-panel").querySelectorAll("[data-st-go]").forEach((b) => { b.onclick = () => { PG.switchTab(Number(b.dataset.stGo)); }; });
      awardBadge("security_map");
    },
    next() { this.sel = (this.sel + 1) % this.items.length; this.render(); },
    prev() { this.sel = (this.sel - 1 + this.items.length) % this.items.length; this.render(); },
    seek(i) { this.sel = i % this.items.length; this.render(); },
    reset() { stopPlayback(); this.sel = 1; this.render(); },
  };

  /* -- Badges & boot ----------------------------------------------------------- */


  /* =========================================================================
     TAB 09: 前沿新章交互实验台（数字口径 100% 取自对应章节 calc/NN.py 实跑）
     ========================================================================= */
  const FRONTIER_SCENARIOS = [
  {
    "id": "sec24",
    "chapter": "SEC-24",
    "href": "../24-multi-agent-zero-trust-provenance/",
    "name": "跨 Agent 提示词蠕虫再生数 R0（calc/24.py）",
    "xLabel": "单跳消息总线扇出度 k",
    "yLabel": "跨 Agent 感染再生数 R0",
    "xMin": 1,
    "xMax": 5,
    "xStep": 0.5,
    "xDefault": 4.5,
    "critX": 1.35,
    "critNote": "R0=1 爆发红线",
    "riskName": "自由文本无隔离 (p=0.88×0.85)",
    "safeName": "签名 Schema+污点隔离",
    "xs": [
      1.0,
      1.5,
      2.0,
      3.0,
      4.0,
      4.5,
      5.0
    ],
    "riskYs": [
      0.75,
      1.12,
      1.5,
      2.24,
      2.99,
      3.37,
      3.74
    ],
    "safeYs": [
      0.06,
      0.09,
      0.12,
      0.18,
      0.24,
      0.27,
      0.3
    ],
    "unit": "",
    "blurb": "自由文本消息总线扇出 k=4.5 时 R0=3.366，3 跳即感染 20.8 个 Agent；强制签名遥测凭证与 Schema 污点隔离将 R0 压在 0.30 以下。"
  }
];

  function interpSeries(xs, ys, x) {
    if (x <= xs[0]) return ys[0];
    if (x >= xs[xs.length - 1]) return ys[ys.length - 1];
    for (let i = 0; i < xs.length - 1; i++) {
      if (x >= xs[i] && x <= xs[i + 1]) {
        const t = (x - xs[i]) / (xs[i + 1] - xs[i]);
        return ys[i] + t * (ys[i + 1] - ys[i]);
      }
    }
    return ys[ys.length - 1];
  }

  const tabFrontier = {
    scenIdx: 0,
    x: FRONTIER_SCENARIOS[0].xDefault,
    render() {
      const s = FRONTIER_SCENARIOS[this.scenIdx % FRONTIER_SCENARIOS.length];
      if (this.x < s.xMin || this.x > s.xMax) this.x = s.xDefault;
      const W = 780, H = 430;
      const x0 = 74, x1 = W - 46, y0 = 64, y1 = 286;
      const allYs = [...s.riskYs, ...s.safeYs];
      const minY = Math.min(0, ...allYs);
      const maxY = Math.max(...allYs) * 1.12 || 1;
      const px = (xv) => x0 + ((xv - s.xMin) / (s.xMax - s.xMin)) * (x1 - x0);
      const py = (yv) => y1 - ((yv - minY) / (maxY - minY)) * (y1 - y0);

      let svg = "";
      svg += svgText(W / 2, 24, `${s.chapter} · ${s.name}`, { size: 13.5, weight: 800, fill: "var(--ink)" });
      svg += sketchLine(x0, y1, x1, y1, { seed: `fr-ax-${s.id}`, stroke: "var(--ink)", width: 2, single: true });
      svg += sketchLine(x0, y1, x0, y0, { seed: `fr-ay-${s.id}`, stroke: "var(--ink)", width: 2, single: true });
      svg += svgText(x0 - 10, y0 - 6, s.yLabel, { size: 10, mono: true, fill: "var(--ink-muted)", anchor: "end" });
      svg += svgText((x0 + x1) / 2, y1 + 24, s.xLabel, { size: 10.5, mono: true, fill: "var(--ink-muted)" });

      // 临界参考虚线（不用 sketchZigzag，用标准虚线 + 圆点）
      const cx = px(s.critX);
      svg += sketchLine(cx, y1, cx, y0, { seed: `fr-cr-${s.id}`, stroke: "var(--amber-stroke)", width: 1.8, dashed: "6 4", single: true });
      svg += svgText(Math.min(x1 - 54, Math.max(x0 + 54, cx)), y0 + 10, s.critNote, { size: 10, mono: true, weight: 700, fill: "var(--amber-text)" });

      // 风险曲线（红）与稳态/治理曲线（绿）
      for (let i = 0; i < s.xs.length - 1; i++) {
        svg += sketchLine(px(s.xs[i]), py(s.riskYs[i]), px(s.xs[i + 1]), py(s.riskYs[i + 1]), { seed: `fr-r-${s.id}-${i}`, stroke: "var(--red-stroke)", width: 2.8 });
        svg += sketchLine(px(s.xs[i]), py(s.safeYs[i]), px(s.xs[i + 1]), py(s.safeYs[i + 1]), { seed: `fr-g-${s.id}-${i}`, stroke: "var(--green-stroke)", width: 2.4, dashed: "6 4" });
      }
      const curRisk = interpSeries(s.xs, s.riskYs, this.x);
      const curSafe = interpSeries(s.xs, s.safeYs, this.x);
      const curPx = px(this.x);
      svg += sketchLine(curPx, y1, curPx, y0, { seed: `fr-cur-${s.id}`, stroke: "var(--blue-stroke)", width: 2, dashed: "4 4", single: true });
      svg += sketchCircle(curPx, py(curRisk), 7, { seed: `fr-pr-${s.id}`, fill: "var(--red-fill)", stroke: "var(--red-stroke)", width: 2.4, shadow: true });
      svg += sketchCircle(curPx, py(curSafe), 6, { seed: `fr-pg-${s.id}`, fill: "var(--green-fill)", stroke: "var(--green-stroke)", width: 2.2 });

      // 图例 + 底栏判词
      svg += sketchLine(x0 + 10, y1 + 48, x0 + 38, y1 + 48, { seed: `fr-lr-${s.id}`, stroke: "var(--red-stroke)", width: 2.8, single: true });
      svg += svgText(x0 + 46, y1 + 52, `${s.riskName}: ${curRisk.toFixed(2)}${s.unit}`, { size: 10.5, mono: true, fill: "var(--red-text)", anchor: "start" });
      svg += sketchLine(W / 2 + 10, y1 + 48, W / 2 + 38, y1 + 48, { seed: `fr-lg-${s.id}`, stroke: "var(--green-stroke)", width: 2.4, dashed: "5 3", single: true });
      svg += svgText(W / 2 + 46, y1 + 52, `${s.safeName}: ${curSafe.toFixed(2)}${s.unit}`, { size: 10.5, mono: true, fill: "var(--green-text)", anchor: "start" });

      const crossed = this.x >= s.critX;
      svg += sketchRect(x0, y1 + 72, x1 - x0, 44, {
        seed: `fr-box-${s.id}`,
        fill: crossed ? "var(--red-fill)" : "var(--green-fill)",
        stroke: crossed ? "var(--red-stroke)" : "var(--green-stroke)",
        width: 1.8, shadow: true, rx: 8,
      });
      svg += svgText((x0 + x1) / 2, y1 + 98, crossed ? `⚠ 参数 ${this.x} 已跨过临界区（${s.critNote}）· 对比红/绿曲线落差` : `✓ 参数 ${this.x} 尚处安全区 · 继续向右拖动可触发临界拐点`, {
        size: 11.5, weight: 800, fill: crossed ? "var(--red-text)" : "var(--green-text)",
      });

      $("stage-host").innerHTML = wrapSvg(W, H, svg);
      setCaption(s.blurb, crossed);
      setPlaybackUI(0, 0, false);
      $("stage-title").textContent = `${s.chapter} · ${s.name}`;
      $("stage-subtitle").textContent = "前沿补篇可拖参数实验室 · 红线无治理 vs 绿线护栏口径（全部源自 calc/ 实算）";
      $("stage-header-extra").innerHTML = `<span class="stamp-badge" style="color:${crossed ? "var(--red-stroke)" : "var(--green-stroke)"}">${s.chapter}</span>`;

      $("invariant-panel").innerHTML = renderStatusCard(
        crossed ? "violated" : "ok",
        crossed ? "已跨临界拐点" : "处于稳态安全区",
        `${s.chapter} · x=${this.x}`,
        [
          { label: s.riskName, val: `${curRisk.toFixed(2)}${s.unit}`, cls: "red" },
          { label: s.safeName, val: `${curSafe.toFixed(2)}${s.unit}`, cls: "green" },
          { label: "临界阈值", val: s.critNote, cls: "blue" },
        ]
      );
      if (crossed) awardBadge("frontier_lab");

      const scenButtons = FRONTIER_SCENARIOS.length > 1
        ? `<div class="ctrl-group"><div class="ctrl-label"><span>切换前沿新章场景</span></div><div class="seg-control">${FRONTIER_SCENARIOS.map((sc, i) => `<button class="seg-btn ${i === this.scenIdx ? "active" : ""}" data-fr-sc="${i}" type="button">${esc(sc.chapter)}</button>`).join("")}</div></div>`
        : "";
      $("controls-panel").innerHTML = `
        <div class="panel-heading"><span>前沿新章参数调节</span></div>
        ${scenButtons}
        <div class="ctrl-group">
          <div class="ctrl-label"><span>${esc(s.xLabel)} = <strong>${this.x}</strong></span></div>
          <input type="range" id="fr-slider" min="${s.xMin}" max="${s.xMax}" step="${s.xStep}" value="${this.x}" style="width:100%" />
        </div>
      `;
      $("controls-panel").querySelectorAll("[data-fr-sc]").forEach((b) => {
        b.onclick = () => {
          this.scenIdx = Number(b.dataset.frSc);
          this.x = FRONTIER_SCENARIOS[this.scenIdx].xDefault;
          this.render();
        };
      });
      const sl = $("fr-slider");
      if (sl) sl.oninput = () => { this.x = Number(sl.value); this.render(); };

      $("explainer-panel").innerHTML = renderExplainer(
        `${s.chapter} 为什么必须用定量曲线卡红线？`,
        `<p>${esc(s.blurb)}</p>`,
        s.href,
        `阅读 ${s.chapter} 完整正文章节`
      );
    },
    next() { stopPlayback(); },
    prev() { stopPlayback(); },
    seek() {},
    reset() {
      const s = FRONTIER_SCENARIOS[this.scenIdx % FRONTIER_SCENARIOS.length];
      this.x = s.xDefault;
      this.render();
    },
  };

  const BADGES = {
    entropy_128: { icon: "🔑", name: "够 NIST", desc: "推凭据熵到 128bit 以上" },
    tls_storm: { icon: "🔐", name: "超核握手", desc: "让 TLS 总额超 32 核网关" },
    short_cert: { icon: "📜", name: "160h 证", desc: "证书寿命拖到 160h 看自动化必须" },
    ocsp_storm: { icon: "🧾", name: "Stapling 穿透", desc: "OCSP Stapling 命中拖 0-50% 看源站爆" },
    jwt_tradeoff: { icon: "⏳", name: "找出乔点", desc: "JWT 匹久降低 30× 以上看选择与漆损" },
    kms_storm: { icon: "🧬", name: "KMS 颛穹", desc: "让 KMS 超 quota 10× 看冷启动风险" },
    rbac_boom: { icon: "🚪", name: "规则 ×3K", desc: "RBAC 静态角色推上 5 万看维度爆炸" },
    security_map: { icon: "🗺", name: "安全地图", desc: "打开安全时间剧场看全书结构" },
    frontier_lab: { icon: "🔐", name: "零信任证据通关", desc: "在 SEC-24 实验台看穿自由文本总线蠕虫 R0 爆炸" },
  };

  const TABS = [tabEntropy, tabTls, tabCert, tabOcsp, tabJwt, tabKms, tabRbac, tabTheater, tabFrontier];

  const TAB_STATE_FIELDS = {
    0: ["len", "alpha", "rateExp"],
    1: ["connQps", "sign"],
    2: ["lifeH", "retryH", "skewMin"],
    3: ["staple", "handshakeQps"],
    4: ["ttl", "users", "reqQps", "nodes", "jwksTtl"],
    5: ["scenario"],
    6: ["jobs", "envs", "regions", "projects"],
    7: ["sel"],
    8: ["scenIdx", "x"],
  };

  PG.boot({
    book: { slug: "sre-security", title: "SRE-Security", siteTitle: "SRE-Security", home: "../" },
    tabs: TABS,
    badges: BADGES,
    stateFields: TAB_STATE_FIELDS,
  });
})();
