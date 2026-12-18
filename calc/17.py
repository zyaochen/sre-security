#!/usr/bin/env python3
"""SEC-17 calculation models: ReDoS backtracking vs linear NFA, Token Bucket / GCRA shaping, HTTP/2 Rapid Reset, and feature circuit breaker.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/17-waf-bot-edge-guardrails.md.
"""
from __future__ import annotations

import argparse
import json
import sys


def model1_redos_backtracking_vs_linear(
    c_bt_ns: float = 5.0,
    c_lin_ns_per_byte: float = 8.0,
    worker_timeout_s: float = 0.5,
) -> list[dict[str, float | int | bool]]:
    """复算恶意输入 n=15..40 B 下回溯型 NFA（O(2^n)）与 Thompson NFA / RE2（O(n)）单包耗时及减速比。"""
    rows: list[dict[str, float | int | bool]] = []
    for n in (15, 20, 25, 28, 30, 40):
        t_bt_s = (2**n) * c_bt_ns * 1e-9
        t_lin_us = n * c_lin_ns_per_byte * 1e-3
        slowdown = (t_bt_s * 1e6) / t_lin_us
        rows.append(
            {
                "input_bytes": n,
                "backtrack_s": round(t_bt_s, 4),
                "backtrack_min": round(t_bt_s / 60.0, 2),
                "linear_us": round(t_lin_us, 3),
                "slowdown_x": round(slowdown),
                "exceeds_0_5s_worker_timeout": t_bt_s > worker_timeout_s,
            }
        )
    return rows


def model2_token_bucket_and_gcra_shaping(
    rate_rps: float = 1_000.0,
    burst_tokens: float = 500.0,
) -> dict[str, object]:
    """复算 r=1,000 RPS、b=500 令牌桶在四档突发洪峰下的缓冲吸收时长、丢弃比例与等价 GCRA 参数。"""
    rows: list[dict[str, float | int]] = []
    for incoming in (1_250.0, 2_000.0, 3_500.0, 10_000.0):
        absorb_s = burst_tokens / (incoming - rate_rps)
        drop_pct = ((incoming - rate_rps) / incoming) * 100.0
        allowed = min(incoming, rate_rps)
        rows.append(
            {
                "incoming_rps": int(incoming),
                "burst_absorbed_s": round(absorb_s, 3),
                "steady_drop_pct": round(drop_pct, 2),
                "allowed_rps": round(allowed, 1),
            }
        )
    return {
        "rate_rps": rate_rps,
        "burst_tokens": burst_tokens,
        "gcra_emission_interval_ms": round((1.0 / rate_rps) * 1000.0, 3),
        "gcra_delay_tolerance_tau_s": round(burst_tokens / rate_rps, 3),
        "tiers": rows,
    }


def model3_http2_rapid_reset_and_goaway_gate(
    max_concurrent_streams: int = 100,
    rtt_ms: float = 50.0,
    cloudflare_peak_rps: float = 201_000_000.0,
    cloudflare_botnet_nodes: int = 20_000,
    google_peak_rps: float = 398_000_000.0,
) -> dict[str, object]:
    """核算 HTTP/2 正常单连接吞吐上限、Rapid Reset 公开攻击规模与 GOAWAY 累计取消率熔断门禁。"""
    normal_conn_rps = max_concurrent_streams / (rtt_ms / 1000.0)
    per_bot_rps = cloudflare_peak_rps / float(cloudflare_botnet_nodes)

    def should_goaway(total_streams: int, reset_streams: int) -> bool:
        return total_streams > 100 and (reset_streams / float(total_streams)) > 0.50

    return {
        "normal_conn_rps_at_50ms_rtt": round(normal_conn_rps, 1),
        "cloudflare_peak_rps": int(cloudflare_peak_rps),
        "cloudflare_avg_rps_per_bot": round(per_bot_rps, 1),
        "google_peak_rps": int(google_peak_rps),
        "nginx_loop_new_stream_cap": 2 * max_concurrent_streams,
        "keepalive_requests_cap": 1_000,
        "goaway_normal_client_150_streams_5_resets": should_goaway(150, 5),
        "goaway_rapid_reset_120_streams_95_resets": should_goaway(120, 95),
    }


def model4_feature_file_circuit_breaker_and_canary(
    baseline_features: int = 60,
    max_prealloc_features: int = 200,
    delta_limit_pct: float = 20.0,
    cap_guard_pct: float = 80.0,
) -> dict[str, object]:
    """核算动态特征文件读取侧 ±20% / 80% 内存槽断路器（复现 2025-11-18 翻倍越界）与金丝雀自动回滚门禁。"""
    def loader_accepts(new_count: int) -> tuple[bool, str]:
        delta_pct = abs(new_count - baseline_features) / float(baseline_features) * 100.0
        util_pct = (new_count / float(max_prealloc_features)) * 100.0
        if new_count > max_prealloc_features:
            return False, "exceeds_hard_limit"
        if util_pct >= cap_guard_pct:
            return False, "exceeds_80pct_guard"
        if delta_pct > delta_limit_pct:
            return False, "exceeds_20pct_delta"
        return True, "accepted"

    cases = [
        ("正常微调（64 项特征）", 64),
        ("数据库权限重复导出翻倍（120 项特征）", 120),
        ("超预分配内存上限（210 项特征）", 210),
    ]
    eval_rows = []
    for label, count in cases:
        ok, reason = loader_accepts(count)
        eval_rows.append(
            {
                "case": label,
                "feature_count": count,
                "loader_accepted": ok,
                "reason": reason,
            }
        )
    return {
        "cloudflare_2025_core_outage_min": 190,     # 11:20 -> 14:30 UTC
        "cloudflare_2025_total_recovery_min": 346,  # 11:20 -> 17:06 UTC (5 h 46 min)
        "cloudflare_2019_waf_outage_min": 27,
        "crowdstrike_2024_rollback_min": 78,
        "loader_circuit_breaker_cases": eval_rows,
        "auto_rollback_max_s": 5,
        "rollback_triggers": {
            "delta_403_429_pct": 0.2,
            "delta_5xx_pct": 0.05,
            "gateway_cpu_pct": 75.0,
        },
    }


def run_all() -> dict[str, object]:
    return {
        "model1_redos_backtracking_vs_linear": model1_redos_backtracking_vs_linear(),
        "model2_token_bucket_and_gcra_shaping": model2_token_bucket_and_gcra_shaping(),
        "model3_http2_rapid_reset_and_goaway_gate": model3_http2_rapid_reset_and_goaway_gate(),
        "model4_feature_file_circuit_breaker_and_canary": model4_feature_file_circuit_breaker_and_canary(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_redos_backtracking_vs_linear"]
    assert m1[0]["backtrack_s"] == 0.0002 and m1[0]["linear_us"] == 0.120 and m1[0]["slowdown_x"] == 1_365
    assert m1[1]["backtrack_s"] == 0.0052 and m1[1]["linear_us"] == 0.160 and m1[1]["slowdown_x"] == 32_768
    assert m1[2]["backtrack_s"] == 0.1678 and m1[2]["linear_us"] == 0.200 and m1[2]["slowdown_x"] == 838_861
    assert m1[3]["backtrack_s"] == 1.3422 and m1[3]["linear_us"] == 0.224 and m1[3]["slowdown_x"] == 5_991_863
    assert m1[4]["backtrack_s"] == 5.3687 and m1[4]["linear_us"] == 0.240 and m1[4]["slowdown_x"] == 22_369_621
    assert m1[5]["backtrack_min"] > 90.0

    m2 = res["model2_token_bucket_and_gcra_shaping"]
    t = m2["tiers"]
    assert t[0]["burst_absorbed_s"] == 2.0 and t[0]["steady_drop_pct"] == 20.0
    assert t[1]["burst_absorbed_s"] == 0.5 and t[1]["steady_drop_pct"] == 50.0
    assert t[2]["burst_absorbed_s"] == 0.2 and t[2]["steady_drop_pct"] == 71.43
    assert t[3]["burst_absorbed_s"] == 0.056 and t[3]["steady_drop_pct"] == 90.0
    assert m2["gcra_emission_interval_ms"] == 1.0 and m2["gcra_delay_tolerance_tau_s"] == 0.5

    m3 = res["model3_http2_rapid_reset_and_goaway_gate"]
    assert m3["normal_conn_rps_at_50ms_rtt"] == 2_000.0
    assert m3["goaway_normal_client_150_streams_5_resets"] is False
    assert m3["goaway_rapid_reset_120_streams_95_resets"] is True

    m4 = res["model4_feature_file_circuit_breaker_and_canary"]
    assert m4["cloudflare_2025_total_recovery_min"] == 346
    assert m4["loader_circuit_breaker_cases"][0]["loader_accepted"] is True
    assert m4["loader_circuit_breaker_cases"][1]["loader_accepted"] is False
    assert m4["loader_circuit_breaker_cases"][2]["loader_accepted"] is False

    print("SELFTEST PASS: all 4 SEC-17 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-17 calculation models")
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
            print(" ", v)
    return 0


if __name__ == "__main__":
    sys.exit(main())
