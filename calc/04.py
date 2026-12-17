#!/usr/bin/env python3
"""SEC-04 calculation models: Automated cert renewal windows, manual outage probability, ACME rate-limit lockout, and dual-root/clock-skew bounds.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/04-cert-rotation-outages.md.
"""
from __future__ import annotations

import argparse
import json
import math
import sys


def model1_cert_renewal_window_ladder(
    renew_left_frac: float = 0.333333,
    retry_interval_hours: float = 6.0,
    clock_skew_min: float = 5.0,
) -> list[dict[str, float | int | str]]:
    """核算五档证书生命周期在 2/3 寿命水线下的续期点、净逃生余量与 6 h 重试次数。"""
    tiers = [
        ("200 天证（2026-03 SC-081v3）", 4800.0),
        ("100 天证（2027-03 SC-081v3）", 2400.0),
        ("90 天证（ACME 经典基线）", 2160.0),
        ("47 天证（2029-03 终局上限）", 1128.0),
        ("160 小时短期证（Let's Encrypt 免 OCSP）", 160.0),
    ]
    rows: list[dict[str, float | int | str]] = []
    for label, life_h in tiers:
        renew_at_h = life_h * (1.0 - renew_left_frac)
        margin_h = max(0.0, life_h * renew_left_frac - clock_skew_min / 60.0)
        retries = math.floor(margin_h / retry_interval_hours)
        rows.append(
            {
                "tier": label,
                "lifetime_hours": life_h,
                "renew_at_hours": round(renew_at_h, 1),
                "margin_hours": round(margin_h, 2),
                "max_6h_retries": retries,
            }
        )
    return rows


def model2_manual_rotation_annual_outage_prob(
    cert_count: int = 150,
    single_error_prob: float = 0.002,
) -> list[dict[str, float | int | str]]:
    """核算 47 天、90 天与 398 天周期下手工续签全年的变更单总数与至少一次生产断流概率。"""
    tiers = [
        ("47 天周期（2/3 寿命续期，约 12 次/证·年）", 47.0, 12),
        ("90 天周期（2/3 寿命续期，约 6 次/证·年）", 90.0, 6),
        ("398 天周期（2/3 寿命续期，约 2 次/证·年）", 398.0, 2),
    ]
    rows: list[dict[str, float | int | str]] = []
    for label, life_d, rounded_rot in tiers:
        exact_rot = 365.0 / (life_d * (2.0 / 3.0))
        annual_changes = cert_count * rounded_rot
        outage_prob = 1.0 - math.pow(1.0 - single_error_prob, annual_changes)
        rows.append(
            {
                "profile": label,
                "exact_rotations_per_cert_year": round(exact_rot, 2),
                "annual_manual_changes": annual_changes,
                "single_change_error_pct": round(single_error_prob * 100.0, 2),
                "annual_outage_prob_pct": round(outage_prob * 100.0, 2),
            }
        )
    return rows


def model3_acme_rate_limit_lockout(
    prod_dup_limit: int = 5,
    window_hours: float = 168.0,
    staging_dup_limit: int = 30_000,
    crash_restarts: int = 6,
) -> dict[str, object]:
    """核算无状态 CrashLoopBackOff 撞击 Let's Encrypt 重复证书限流的自锁耗时与 Staging 对照。"""
    refill_interval_h = window_hours / float(prod_dup_limit)  # 33.6 h (~34 h)
    locked_on_restart = crash_restarts > prod_dup_limit
    staging_ratio = staging_dup_limit / float(prod_dup_limit)
    return {
        "prod_duplicate_limit_per_168h": prod_dup_limit,
        "refill_interval_hours": round(refill_interval_h, 1),
        "crash_restarts_simulated": crash_restarts,
        "hits_http_429_lockout": locked_on_restart,
        "min_wait_for_next_slot_hours": round(refill_interval_h, 1) if locked_on_restart else 0.0,
        "staging_headroom_multiplier": staging_ratio,
        "other_prod_quotas": {
            "certs_per_registered_domain_168h": 50,
            "new_orders_per_3h": 300,
            "failed_validations_per_1h": 5,
        },
    }


def model4_dual_root_rotation_and_clock_skew_backdate(
    max_leaf_ttl_days: int = 30,
    stage_boundaries_days: tuple[int, int, int, int, int] = (0, 15, 45, 75, 90),
    sds_push_delay_s: float = 2.0,
) -> dict[str, object]:
    """核算 (A) 四阶段双根换锚的旧叶证排空安全窗，以及 (B) notBefore 回拨与两端时钟偏置的生效余量。"""
    s0, s1, s2, s3, s4 = stage_boundaries_days
    stage3_drain_days = s3 - s2
    drain_safe = stage3_drain_days >= max_leaf_ttl_days

    clock_cases = [
        ("零回拨（0 s）+ 客户端慢钟 -180 s + SDS +2 s", 0.0, -180.0),
        ("回拨 -5 min（300 s）+ 客户端慢钟 -180 s + SDS +2 s", 300.0, -180.0),
        ("回拨 -5 min（300 s）+ 健康 chronyd -50 ms + SDS +2 s", 300.0, -0.05),
    ]
    skew_rows: list[dict[str, float | str | bool]] = []
    for label, backdate_s, client_skew_s in clock_cases:
        # 证书生效时刻为 T_issue - backdate_s，验证端检查时刻为 T_issue + sds_push_delay_s + client_skew_s
        effective_margin_s = sds_push_delay_s + client_skew_s + backdate_s
        skew_rows.append(
            {
                "case": label,
                "backdate_sec": backdate_s,
                "client_skew_sec": client_skew_s,
                "sds_push_delay_sec": sds_push_delay_s,
                "validity_margin_sec": round(effective_margin_s, 2),
                "handshake_ok": effective_margin_s >= 0.0,
            }
        )

    return {
        "dual_root_rotation": {
            "total_span_days": s4 - s0,
            "stage2_dual_root_verify_days": s2 - s1,
            "stage3_old_leaf_drain_days": stage3_drain_days,
            "max_leaf_ttl_days": max_leaf_ttl_days,
            "zero_outage_drain_satisfied": drain_safe,
        },
        "not_before_clock_skew_cases": skew_rows,
    }


def run_all() -> dict[str, object]:
    return {
        "model1_cert_renewal_window_ladder": model1_cert_renewal_window_ladder(),
        "model2_manual_rotation_annual_outage_prob": model2_manual_rotation_annual_outage_prob(),
        "model3_acme_rate_limit_lockout": model3_acme_rate_limit_lockout(),
        "model4_dual_root_rotation_and_clock_skew_backdate": model4_dual_root_rotation_and_clock_skew_backdate(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_cert_renewal_window_ladder"]
    assert m1[0]["renew_at_hours"] == 3200.0 and m1[0]["margin_hours"] == 1599.92 and m1[0]["max_6h_retries"] == 266
    assert m1[1]["renew_at_hours"] == 1600.0 and m1[1]["margin_hours"] == 799.92 and m1[1]["max_6h_retries"] == 133
    assert m1[2]["renew_at_hours"] == 1440.0 and m1[2]["margin_hours"] == 719.92 and m1[2]["max_6h_retries"] == 119
    assert m1[3]["renew_at_hours"] == 752.0 and m1[3]["margin_hours"] == 375.92 and m1[3]["max_6h_retries"] == 62
    assert m1[4]["renew_at_hours"] == 106.7 and m1[4]["margin_hours"] == 53.25 and m1[4]["max_6h_retries"] == 8

    m2 = res["model2_manual_rotation_annual_outage_prob"]
    assert m2[0]["exact_rotations_per_cert_year"] == 11.65
    assert m2[0]["annual_manual_changes"] == 1800
    assert m2[0]["annual_outage_prob_pct"] == 97.28

    m3 = res["model3_acme_rate_limit_lockout"]
    assert m3["refill_interval_hours"] == 33.6
    assert m3["hits_http_429_lockout"] is True
    assert m3["staging_headroom_multiplier"] == 6000.0

    m4 = res["model4_dual_root_rotation_and_clock_skew_backdate"]
    assert m4["dual_root_rotation"]["zero_outage_drain_satisfied"] is True
    cases = m4["not_before_clock_skew_cases"]
    assert cases[0]["validity_margin_sec"] == -178.0 and cases[0]["handshake_ok"] is False
    assert cases[1]["validity_margin_sec"] == 122.0 and cases[1]["handshake_ok"] is True
    assert cases[2]["validity_margin_sec"] == 301.95 and cases[2]["handshake_ok"] is True

    print("SELFTEST PASS: all 4 SEC-04 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-04 calculation models")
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
