#!/usr/bin/env python3
"""SEC-16 calculation models: SBOM vulnerability MTTR & exposure, VEX reachability trimming, Sigstore SET window, and HPA digest cache.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/16-supply-chain-slsa-sigstore.md.
"""
from __future__ import annotations

import argparse
import json
import sys


def model1_vuln_mttr_and_mean_exposure(
    instances: int = 4_000,
    bake_h: float = 0.5,
) -> list[dict[str, float | int | str]]:
    """复算 4,000 实例在人工扫盘、SBOM+VEX 自动重编、基础层预热+P2P 三档流水线下的全量 MTTR 与平均暴露窗。"""
    tiers = [
        ("无 SBOM 人工登机扫盘（prep 12 h, 400/h）", 12.0, 400.0),
        ("SBOM+VEX 15 min 定界 + SLSA 自动重编（prep 1.5 h, 1,000/h）", 1.5, 1_000.0),
        ("基础层预热 + P2P 极速滚动（prep 0.5 h, 2,000/h）", 0.5, 2_000.0),
    ]
    base_mean_exp = 12.0 + bake_h + (instances / (2.0 * 400.0))  # 17.50 h
    rows: list[dict[str, float | int | str]] = []
    for label, prep_h, rate_h in tiers:
        sweep_h = instances / rate_h
        rollout_h = bake_h + sweep_h
        full_mttr_h = prep_h + rollout_h
        mean_exp_h = prep_h + bake_h + (sweep_h / 2.0)
        cut_pct = ((base_mean_exp - mean_exp_h) / base_mean_exp) * 100.0
        rows.append(
            {
                "tier": label,
                "prep_h": prep_h,
                "rate_per_h": rate_h,
                "rollout_h": round(rollout_h, 2),
                "full_mttr_h": round(full_mttr_h, 2),
                "mean_exposure_h": round(mean_exp_h, 2),
                "exposure_cut_vs_manual_pct": round(cut_pct, 1),
            }
        )
    return rows


def model2_vex_reachability_workload_trimming(
    matched_instances: int = 4_000,
    reachable_fraction: float = 0.20,
    prep_h: float = 1.5,
    bake_h: float = 0.5,
    rollout_rate_h: float = 1_000.0,
) -> dict[str, float | int]:
    """核算 OpenVEX 裁剪 80% 不可达依赖告警后，需滚动实例数、扫描清扫时长与总修复窗口的压缩效果。"""
    affected = int(round(matched_instances * reachable_fraction))
    not_affected = matched_instances - affected
    sweep_all_h = matched_instances / rollout_rate_h
    sweep_vex_h = affected / rollout_rate_h
    mttr_all_h = prep_h + bake_h + sweep_all_h
    mttr_vex_h = prep_h + bake_h + sweep_vex_h
    return {
        "sbom_matched_instances": matched_instances,
        "vex_affected_instances": affected,
        "vex_not_affected_trimmed": not_affected,
        "ticket_noise_cut_pct": round((not_affected / float(matched_instances)) * 100.0, 1),
        "sweep_without_vex_h": round(sweep_all_h, 2),
        "sweep_with_vex_h": round(sweep_vex_h, 2),
        "full_mttr_with_vex_h": round(mttr_vex_h, 2),
        "mttr_reduction_pct": round(((mttr_all_h - mttr_vex_h) / mttr_all_h) * 100.0, 1),
    }


def model3_sigstore_set_timestamp_verification(
    cert_ttl_s: int = 600,
) -> list[dict[str, int | str | bool]]:
    """验证 Sigstore Fulcio 10 min 短期证书叠加 Rekor SET 时间戳后，数年后仍可离线验签且过期后无法补签。"""
    t_not_before = 0
    t_not_after = cert_ttl_s
    cases = [
        ("正常签发：+12 s 入 Rekor，3 年后验签", 12, 3 * 365 * 86_400),
        ("内存残影泄露：11 min（665 s）后盗签入树", 665, 670),
        ("时间回拨伪造：证书生效前（-5 s）时间戳", -5, 100),
    ]
    rows: list[dict[str, int | str | bool]] = []
    for label, t_rekor, t_verify in cases:
        cert_expired_at_verify = t_verify > t_not_after
        set_in_window = t_not_before <= t_rekor <= t_not_after
        rows.append(
            {
                "case": label,
                "t_rekor_s": t_rekor,
                "t_verify_s": t_verify,
                "cert_expired_at_verify_time": cert_expired_at_verify,
                "verification_passes": set_in_window,
            }
        )
    return rows


def model4_admission_digest_cache_hpa_burst(
    initial_replicas: int = 200,
    target_replicas: int = 1_200,
    remote_verify_ms: float = 250.0,
    cached_verify_ms: float = 1.0,
    cache_ttl_min: int = 60,
) -> dict[str, float | int | bool]:
    """核算大促 HPA 从 200 扩至 1,200 副本时，按 @sha256 摘要建 60 min 本地缓存对外部调用数与命中率的改善。"""
    new_pods = target_replicas - initial_replicas
    uncached_remote_calls = new_pods
    cached_remote_calls = 1
    cache_hits = new_pods - cached_remote_calls
    hit_rate_pct = (cache_hits / float(new_pods)) * 100.0
    uncached_total_io_s = (new_pods * remote_verify_ms) / 1000.0
    cached_total_io_s = (cached_remote_calls * remote_verify_ms + cache_hits * cached_verify_ms) / 1000.0
    return {
        "hpa_new_pods": new_pods,
        "cache_ttl_min": cache_ttl_min,
        "uncached_remote_calls": uncached_remote_calls,
        "cached_remote_calls": cached_remote_calls,
        "cache_hit_rate_pct": round(hit_rate_pct, 2),
        "meets_99pct_hit_target": hit_rate_pct > 99.0,
        "uncached_aggregate_verify_s": round(uncached_total_io_s, 2),
        "cached_aggregate_verify_s": round(cached_total_io_s, 2),
        "remote_call_reduction_x": round(uncached_remote_calls / float(cached_remote_calls), 1),
    }


def run_all() -> dict[str, object]:
    return {
        "model1_vuln_mttr_and_mean_exposure": model1_vuln_mttr_and_mean_exposure(),
        "model2_vex_reachability_workload_trimming": model2_vex_reachability_workload_trimming(),
        "model3_sigstore_set_timestamp_verification": model3_sigstore_set_timestamp_verification(),
        "model4_admission_digest_cache_hpa_burst": model4_admission_digest_cache_hpa_burst(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_vuln_mttr_and_mean_exposure"]
    assert m1[0]["rollout_h"] == 10.5 and m1[0]["full_mttr_h"] == 22.5 and m1[0]["mean_exposure_h"] == 17.5
    assert m1[1]["rollout_h"] == 4.5 and m1[1]["full_mttr_h"] == 6.0 and m1[1]["mean_exposure_h"] == 4.0
    assert m1[1]["exposure_cut_vs_manual_pct"] == 77.1
    assert m1[2]["rollout_h"] == 2.5 and m1[2]["full_mttr_h"] == 3.0 and m1[2]["mean_exposure_h"] == 2.0

    m2 = res["model2_vex_reachability_workload_trimming"]
    assert m2["vex_affected_instances"] == 800 and m2["vex_not_affected_trimmed"] == 3_200
    assert m2["ticket_noise_cut_pct"] == 80.0 and m2["full_mttr_with_vex_h"] == 2.8

    m3 = res["model3_sigstore_set_timestamp_verification"]
    assert m3[0]["cert_expired_at_verify_time"] is True and m3[0]["verification_passes"] is True
    assert m3[1]["verification_passes"] is False
    assert m3[2]["verification_passes"] is False

    m4 = res["model4_admission_digest_cache_hpa_burst"]
    assert m4["hpa_new_pods"] == 1_000 and m4["cache_hit_rate_pct"] == 99.9
    assert m4["meets_99pct_hit_target"] is True and m4["remote_call_reduction_x"] == 1000.0

    print("SELFTEST PASS: all 4 SEC-16 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-16 calculation models")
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
