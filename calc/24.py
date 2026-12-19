#!/usr/bin/env python3
"""SEC-24 calculation models: Multi-agent zero-trust provenance, anti-deception, and Byzantine quarantine.

All 5 models use pure Python stdlib and match the tables/figures in
book/24-multi-agent-zero-trust-provenance.md.
"""
from __future__ import annotations

import argparse
import json
import math
import sys


def model1_prompt_worm_spread(
    n_agents: int = 24,
    avg_fanout: float = 4.5,
    max_hops: int = 5,
) -> dict[str, list[dict[str, float | int | str]]]:
    """核算多 Agent 运维网（N=24, 平均扇出 k=4.5）在不同消息总线架构下的提示词蠕虫基本再生数 R0 与逐跳感染曲线。"""
    profiles = [
        ("自由文本消息总线（无 Schema 无隔离）", 0.88, 0.85),
        ("提示词约束 + 文本分类器", 0.55, 0.60),
        ("强类型 JSON Schema 总线（仅枚举/数值字段）", 0.14, 0.22),
        ("强类型 JSON Schema + 污点阻断总线", 0.08, 0.15),
    ]

    summary_rows: list[dict[str, float | int | str]] = []
    for name, p_inject, p_relay in profiles:
        r0 = avg_fanout * p_inject * p_relay
        beta = min(1.0, r0 / (n_agents - 1))
        infected_wave = 1.0
        cum_infected = 1.0
        susceptible = float(n_agents - 1)
        hop_cum: dict[int, float] = {0: 1.0}
        for hop in range(1, max_hops + 1):
            new_inf = susceptible * (1.0 - (1.0 - beta) ** infected_wave)
            cum_infected = min(float(n_agents), cum_infected + new_inf)
            susceptible = max(0.0, float(n_agents) - cum_infected)
            infected_wave = new_inf
            hop_cum[hop] = round(cum_infected, 2)

        if r0 >= 2.5:
            regime = "超临界暴发：3 跳接管全网"
        elif r0 >= 1.0:
            regime = "超临界蔓延：持续扩散至半数节点"
        elif r0 >= 0.10:
            regime = "亚临界收敛：受控衰减"
        else:
            regime = "单跳有界隔离：几乎零二次传播"

        summary_rows.append(
            {
                "bus_architecture": name,
                "fanout_k": avg_fanout,
                "p_inject": p_inject,
                "p_relay": p_relay,
                "r0": round(r0, 3),
                "cum_hop1": hop_cum[1],
                "cum_hop2": hop_cum[2],
                "cum_hop3": hop_cum[3],
                "cum_hop4": hop_cum[4],
                "cum_hop5": hop_cum[5],
                "hop3_infected_pct": round(hop_cum[3] / n_agents * 100.0, 1),
                "regime": regime,
            }
        )

    fanout_sweep: list[dict[str, float | int]] = []
    for k in (2, 4, 6, 8):
        fanout_sweep.append(
            {
                "fanout_k": k,
                "r0_free_text": round(k * 0.88 * 0.85, 3),
                "r0_prompt_classifier": round(k * 0.55 * 0.60, 3),
                "r0_typed_schema": round(k * 0.14 * 0.22, 3),
                "r0_typed_taint_gated": round(k * 0.08 * 0.15, 3),
            }
        )

    return {"bus_comparison": summary_rows, "fanout_sweep": fanout_sweep}


def model2_attestation_proxy_budget(
    host_cores: int = 64,
    burst_factor: float = 3.0,
    jcs_sha256_us: float = 35.0,
    ed25519_sign_us: float = 45.0,
    envelope_framing_us: float = 25.0,
    ed25519_verify_us: float = 110.0,
    verifications_per_query: int = 2,
    jitter_p99_ms: float = 0.080,
    query_rates_per_min: tuple[int, ...] = (5_000, 15_000, 30_000, 50_000),
) -> dict[str, list[dict[str, float | int | str]]]:
    """核算遥测签名代理（Ed25519 + RFC 8785 JCS）在 5k–50k 查询/分下的 CPU、p99 时延开销与伪造攻击面收敛。"""
    proxy_sign_us = jcs_sha256_us + ed25519_sign_us + envelope_framing_us  # 105 us
    total_cpu_us = proxy_sign_us + verifications_per_query * ed25519_verify_us  # 325 us
    critical_det_ms = (proxy_sign_us + ed25519_verify_us) / 1000.0  # 0.215 ms
    single_core_sign_qps = 1_000_000.0 / proxy_sign_us  # 9523.8 QPS

    overhead_rows: list[dict[str, float | int | str]] = []
    for qpm in query_rates_per_min:
        avg_qps = qpm / 60.0
        burst_qps = avg_qps * burst_factor
        avg_cores = avg_qps * (total_cpu_us / 1_000_000.0)
        avg_host_pct = avg_cores / host_cores * 100.0
        burst_cores = burst_qps * (total_cpu_us / 1_000_000.0)
        burst_host_pct = burst_cores / host_cores * 100.0
        rho_slice = burst_qps / single_core_sign_qps
        added_p99_ms = critical_det_ms + jitter_p99_ms / (1.0 - rho_slice)
        overhead_rows.append(
            {
                "queries_per_min": qpm,
                "avg_qps": round(avg_qps, 1),
                "burst_3x_qps": round(burst_qps, 1),
                "avg_cpu_cores": round(avg_cores, 3),
                "avg_host_64c_pct": round(avg_host_pct, 2),
                "burst_3x_cpu_cores": round(burst_cores, 3),
                "burst_host_64c_pct": round(burst_host_pct, 2),
                "added_p99_ms": round(added_p99_ms, 3),
            }
        )

    forgery_rows: list[dict[str, float | int | str]] = [
        {
            "posture": "无签名原始文本（零凭证）",
            "exposed_vectors": 4,
            "blocked_vectors": 0,
            "blocked_pct": 0.0,
            "residual_weakness": "指标编造、时间窗拼接、查询偷换、凭证幻觉全部可绕过",
        },
        {
            "posture": "无签名 JSON + 静态 SHA-256 摘要",
            "exposed_vectors": 3,
            "blocked_vectors": 1,
            "blocked_pct": 25.0,
            "residual_weakness": "仅防无意截断；攻击者可重算摘要伪造内容与窗口",
        },
        {
            "posture": "Ed25519 签名（缺 query_hash 与时间窗绑定）",
            "exposed_vectors": 2,
            "blocked_vectors": 2,
            "blocked_pct": 50.0,
            "residual_weakness": "可重放历史健康窗口或用宽泛查询替换严格查询",
        },
        {
            "posture": "完整遥测签名代理（Ed25519 + JCS + 窗口/查询/Nonce 绑定）",
            "exposed_vectors": 0,
            "blocked_vectors": 4,
            "blocked_pct": 100.0,
            "residual_weakness": "密码学伪造概率 2^-128；四类欺骗向量全数确定性拦截",
        },
    ]

    return {"overhead_tiers": overhead_rows, "forgery_surface": forgery_rows}


def model3_taint_cleanroom_isolation(
    max_hops: int = 5,
    p_breach_no_taint: float = 0.45,
    p_breach_prompt_sanitize: float = 0.18,
    p_breach_ifc_cleanroom: float = 0.002,
) -> list[dict[str, float | int]]:
    """核算 1–5 跳调用链中不可信载荷抵达写能力执行器的穿透概率（无污点 vs 仅提示词净化 vs 确定性 IFC + 洁净室校验器）。"""
    rows: list[dict[str, float | int]] = []
    for h in range(1, max_hops + 1):
        r_none = 1.0 - (1.0 - p_breach_no_taint) ** h
        r_prompt = 1.0 - (1.0 - p_breach_prompt_sanitize) ** h
        r_ifc = 1.0 - (1.0 - p_breach_ifc_cleanroom) ** h
        rows.append(
            {
                "hops": h,
                "no_taint_reach_pct": round(r_none * 100.0, 2),
                "prompt_sanitize_reach_pct": round(r_prompt * 100.0, 2),
                "ifc_cleanroom_reach_pct": round(r_ifc * 100.0, 2),
                "raw_freetext_ifc_reach_pct": 0.0,
                "risk_reduction_vs_no_taint_x": round(r_none / r_ifc, 1),
            }
        )
    return rows


def model4_cross_domain_corroboration(
    p_a_compromised: float = 0.90,
    p_b_compromised: float = 0.85,
    p_b_miss: float = 0.04,
    p_c_miss: float = 0.03,
    beta_ab_cm: float = 0.005,
    beta_bc_cm: float = 0.001,
    beta_quorum_cm: float = 0.003,
    beta_c_cm: float = 0.002,
) -> list[dict[str, float | str]]:
    """核算应用层(A)、内核 eBPF/网卡(B)与独立计费/状态不变量层(C)跨信任域交叉印证在单域与双域失陷下的残余欺骗率。"""
    # Single-domain compromise: Domain A compromised (p_a = 0.90), B and C intact
    s1_a_only = p_a_compromised
    s1_ab_2of2 = p_a_compromised * p_b_miss + beta_ab_cm
    s1_2of3 = (
        p_a_compromised * (p_b_miss + p_c_miss - p_b_miss * p_c_miss)
        + (1.0 - p_a_compromised) * p_b_miss * p_c_miss
        + beta_quorum_cm
    )
    s1_3of3 = p_a_compromised * (p_b_miss * p_c_miss + beta_bc_cm)

    # Dual-domain compromise: App (A) + Host Root (B) compromised, out-of-band Domain C intact
    s2_a_only = p_a_compromised
    s2_ab_2of2 = p_a_compromised * p_b_compromised
    s2_2of3 = (
        p_a_compromised * p_b_compromised
        + p_a_compromised * (1.0 - p_b_compromised) * p_c_miss
        + (1.0 - p_a_compromised) * p_b_compromised * p_c_miss
    )
    s2_3of3 = p_a_compromised * p_b_compromised * p_c_miss + beta_c_cm

    return [
        {
            "corroboration_policy": "单域信任（仅应用日志/指标 A）",
            "single_domain_A_false_pass_pct": round(s1_a_only * 100.0, 2),
            "dual_domain_AB_false_pass_pct": round(s2_a_only * 100.0, 2),
            "assessment": "单域失陷即全面致盲，不可作为写动作依据",
        },
        {
            "corroboration_policy": "同宿主双域（应用 A + 内核 eBPF/网卡 B）",
            "single_domain_A_false_pass_pct": round(s1_ab_2of2 * 100.0, 2),
            "dual_domain_AB_false_pass_pct": round(s2_ab_2of2 * 100.0, 2),
            "assessment": "可防纯应用造假，但宿主机提权后双域同时坍塌",
        },
        {
            "corroboration_policy": "多数派 2-of-3 仲裁（A / B / C 任二通过）",
            "single_domain_A_false_pass_pct": round(s1_2of3 * 100.0, 2),
            "dual_domain_AB_false_pass_pct": round(s2_2of3 * 100.0, 2),
            "assessment": "高危误区：A 与 B 共享宿主边界，双域失陷即凑齐多数派",
        },
        {
            "corroboration_policy": "三域全票 + 强制带外锚点（A + B + 独立域 C）",
            "single_domain_A_false_pass_pct": round(s1_3of3 * 100.0, 2),
            "dual_domain_AB_false_pass_pct": round(s2_3of3 * 100.0, 2),
            "assessment": "推荐用于高危写操作：单域失陷压至 0.20%，双域失陷压至 2.50%",
        },
    ]


def _solve_banded_arl(
    n_states: int, p_bad: float, step_bad: int, step_good: int
) -> float:
    """Solve exact absorbing Markov chain (I - Q) v = 1 via banded Gaussian elimination."""
    lb = -step_good  # lower bandwidth (e.g. 41)
    ub = step_bad  # upper bandwidth (e.g. 286)
    rows: list[list[float]] = []
    offsets: list[int] = []
    rhs = [1.0] * n_states
    for i in range(n_states):
        off = max(0, i - lb)
        end = min(n_states, i + ub + 1)
        row = [0.0] * (end - off)
        row[i - off] += 1.0
        sg = max(0, i + step_good)
        row[sg - off] -= 1.0 - p_bad
        sb = i + step_bad
        if sb < n_states:
            row[sb - off] -= p_bad
        rows.append(row)
        offsets.append(off)

    for k in range(n_states):
        rk = rows[k]
        ok = offsets[k]
        piv = rk[k - ok]
        k_end = ok + len(rk)
        for i in range(k + 1, min(n_states, k + lb + 1)):
            ri = rows[i]
            oi = offsets[i]
            if k < oi:
                continue
            factor = ri[k - oi] / piv
            if factor == 0.0:
                continue
            ri[k - oi] = 0.0
            for j in range(k + 1, k_end):
                ri[j - oi] -= factor * rk[j - ok]
            rhs[i] -= factor * rhs[k]

    v = [0.0] * n_states
    for k in range(n_states - 1, -1, -1):
        rk = rows[k]
        ok = offsets[k]
        acc = rhs[k]
        for j in range(k + 1, ok + len(rk)):
            acc -= rk[j - ok] * v[j]
        v[k] = acc / rk[k - ok]
    return v[0]


def _cusum_exact_metrics(
    p_bad: float,
    w_bad: float,
    w_good: float,
    threshold_b: float,
    windows: tuple[int, ...] = (10, 100),
    scale: int = 100,
) -> tuple[float, dict[int, float]]:
    """用离散状态马尔可夫链精确计算反射 SPRT（Page CUSUM, 下界 0）的期望隔离声明数（精确求解 (I-Q)v=1）与窗口隔离概率。"""
    n_states = int(math.ceil(threshold_b * scale))  # absorbing state is >= 921
    step_bad = int(round(w_bad * scale))
    step_good = int(round(w_good * scale))  # negative

    # 1. Exact false-quarantine / detection probability within requested step windows
    max_window = max(windows)
    window_set = set(windows)
    probs: dict[int, float] = {}
    dist = [0.0] * (n_states + 1)
    dist[0] = 1.0
    for step in range(1, max_window + 1):
        nxt = [0.0] * (n_states + 1)
        nxt[n_states] = dist[n_states]
        for s in range(n_states):
            prob = dist[s]
            if prob == 0.0:
                continue
            s_bad = min(n_states, s + step_bad)
            s_good = max(0, s + step_good)
            nxt[s_bad] += prob * p_bad
            nxt[s_good] += prob * (1.0 - p_bad)
        dist = nxt
        if step in window_set:
            probs[step] = dist[n_states]

    # 2. Exact expected hitting time (ARL) via banded direct solver for ALL profiles
    arl = _solve_banded_arl(n_states, p_bad, step_bad, step_good)
    return arl, probs


def model5_byzantine_reputation_quarantine(
    p0_honest: float = 0.02,
    p1_design: float = 0.35,
    alpha_fp: float = 0.0001,
    beta_fn: float = 0.01,
    window_claims: int = 100,
    sleeper_clean_claims: int = 200,
) -> dict[str, object]:
    """核算反射 Wald SPRT（Page CUSUM）对拜占庭/幻觉/诚实噪声 Agent 的自动降权至 L0 隔离耗时、误杀率及休眠刷分防御。"""
    threshold_b = math.log((1.0 - beta_fn) / alpha_fp)  # ln(9900) = 9.20029
    absorbing_state = int(math.ceil(threshold_b * 100))  # >= 921
    w_bad = math.log(p1_design / p0_honest)  # +2.8622
    w_good = math.log((1.0 - p1_design) / (1.0 - p0_honest))  # -0.4106

    profiles = [
        ("密码学验签失败（伪造 Ed25519 / 篡改凭证）", 1.00, True),
        ("拜占庭失陷 Agent（极性反转 / 不可验凭证 p=0.75）", 0.75, False),
        ("严重幻觉 Agent（无据声称 / 过期窗口 p=0.35）", 0.35, False),
        ("诚实噪声 Agent（瞬态遥测抖动 p=0.02）", 0.02, False),
    ]

    agent_rows: list[dict[str, float | int | str]] = []
    for name, p_bad, instant_crypto in profiles:
        if instant_crypto:
            arl = 1.0
            p100 = 1.0
            p10 = 1.0
            drift = threshold_b
        else:
            arl, probs = _cusum_exact_metrics(
                p_bad, w_bad, w_good, threshold_b, windows=(10, window_claims)
            )
            p10 = probs[10]
            p100 = probs[window_claims]
            drift = p_bad * w_bad + (1.0 - p_bad) * w_good

        agent_rows.append(
            {
                "agent_profile": name,
                "anomaly_rate": p_bad,
                "expected_llr_drift": round(drift, 3),
                "expected_claims_to_L0": round(arl, 2),
                "quarantine_prob_10_claims_pct": round(p10 * 100.0, 2),
                "quarantine_prob_100_claims_pct": round(p100 * 100.0, 3),
            }
        )

    # Sleeper Agent Reputation Farming comparison:
    # 200 clean claims first, then turn Byzantine (p = 0.75)
    byz_drift = 0.75 * w_bad + 0.25 * w_good  # +2.044
    unbounded_credit = sleeper_clean_claims * abs(w_good)  # 82.116 negative LLR cushion
    unbounded_attack_claims = (unbounded_credit + threshold_b) / byz_drift
    cusum_byz_arl = agent_rows[1]["expected_claims_to_L0"]

    sleeper_comparison = {
        "sleeper_clean_warmup_claims": sleeper_clean_claims,
        "unbounded_llr_credit_accumulated": round(unbounded_credit, 2),
        "unbounded_claims_to_L0_after_betrayal": round(unbounded_attack_claims, 1),
        "cusum_floor0_claims_to_L0_after_betrayal": cusum_byz_arl,
        "sleeper_delay_amplification_x": round(unbounded_attack_claims / float(cusum_byz_arl), 1),
    }

    return {
        "sprt_params": {
            "p0_honest": p0_honest,
            "p1_design": p1_design,
            "alpha_target": alpha_fp,
            "beta_target": beta_fn,
            "threshold_B": round(threshold_b, 3),
            "absorbing_state_scaled_100": absorbing_state,
            "w_bad": round(w_bad, 3),
            "w_good": round(w_good, 3),
        },
        "agent_profiles": agent_rows,
        "sleeper_reputation_farming": sleeper_comparison,
    }


def run_all() -> dict[str, object]:
    return {
        "model1_prompt_worm_spread": model1_prompt_worm_spread(),
        "model2_attestation_proxy_budget": model2_attestation_proxy_budget(),
        "model3_taint_cleanroom_isolation": model3_taint_cleanroom_isolation(),
        "model4_cross_domain_corroboration": model4_cross_domain_corroboration(),
        "model5_byzantine_reputation_quarantine": model5_byzantine_reputation_quarantine(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_prompt_worm_spread"]["bus_comparison"]
    assert m1[0]["r0"] > 2.5 and m1[0]["r0"] == 3.366
    assert m1[0]["hop3_infected_pct"] > 80.0
    assert m1[1]["r0"] > 1.0
    assert m1[2]["r0"] < 0.15 and m1[2]["r0"] == 0.139
    assert m1[3]["r0"] < 0.15 and m1[3]["r0"] == 0.054
    assert m1[3]["cum_hop3"] < 1.1

    m2_ov = res["model2_attestation_proxy_budget"]["overhead_tiers"]
    assert m2_ov[0]["queries_per_min"] == 5_000
    assert m2_ov[3]["queries_per_min"] == 50_000
    assert m2_ov[3]["avg_host_64c_pct"] == 0.42
    assert m2_ov[3]["burst_host_64c_pct"] == 1.27
    assert m2_ov[3]["added_p99_ms"] < 0.35
    assert m2_ov[3]["burst_3x_cpu_cores"] < 1.2
    m2_fg = res["model2_attestation_proxy_budget"]["forgery_surface"]
    assert m2_fg[0]["exposed_vectors"] == 4
    assert m2_fg[3]["exposed_vectors"] == 0
    assert m2_fg[3]["blocked_pct"] == 100.0

    m3 = res["model3_taint_cleanroom_isolation"]
    assert len(m3) == 5
    assert m3[4]["no_taint_reach_pct"] > 90.0
    assert m3[4]["prompt_sanitize_reach_pct"] > 60.0
    assert m3[4]["ifc_cleanroom_reach_pct"] <= 1.0
    assert m3[4]["raw_freetext_ifc_reach_pct"] == 0.0

    m4 = res["model4_cross_domain_corroboration"]
    assert m4[0]["single_domain_A_false_pass_pct"] == 90.0
    assert m4[1]["dual_domain_AB_false_pass_pct"] == 76.5
    assert m4[2]["dual_domain_AB_false_pass_pct"] > 75.0
    assert m4[3]["single_domain_A_false_pass_pct"] == 0.2
    assert m4[3]["dual_domain_AB_false_pass_pct"] == 2.5

    m5 = res["model5_byzantine_reputation_quarantine"]
    assert m5["sprt_params"]["absorbing_state_scaled_100"] == 921
    ap = m5["agent_profiles"]
    assert ap[0]["expected_claims_to_L0"] == 1.0
    assert ap[1]["expected_claims_to_L0"] == 5.34
    assert ap[1]["quarantine_prob_10_claims_pct"] == 99.43
    assert ap[2]["expected_claims_to_L0"] == 13.09
    assert ap[3]["expected_claims_to_L0"] == 94763.06
    assert ap[3]["quarantine_prob_100_claims_pct"] == 0.096
    sl = m5["sleeper_reputation_farming"]
    assert sl["unbounded_claims_to_L0_after_betrayal"] == 44.7
    assert sl["cusum_floor0_claims_to_L0_after_betrayal"] == 5.34
    assert sl["sleeper_delay_amplification_x"] == 8.4

    print("SELFTEST PASS: all 5 SEC-24 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-24 calculation models")
    parser.add_argument("--selftest", action="store_true", help="Run built-in assertions")
    parser.add_argument("--json", action="store_true", help="Print JSON results")
    args = parser.parse_args()
    if args.selftest:
        selftest()
        return 0
    out = run_all()
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        for k, v in out.items():
            print(f"=== {k} ===")
            print(json.dumps(v, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
