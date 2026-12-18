#!/usr/bin/env python3
"""SEC-07 calculation models: SPIFFE SVID renewal & cold boot bursts, Sidecar vs Ambient ztunnel memory, and SPIRE CA rotation.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/07-spiffe-zero-trust.md.
"""
from __future__ import annotations

import argparse
import json
import sys


def model1_spiffe_svid_renewal_table(
    workloads: int = 50_000,
    renew_frac: float = 0.5,
    boot_burst_s: float = 30.0,
    ttls_s: tuple[int, ...] = (300, 900, 1800, 3600, 7200),
    aws_kms_ecc_quota_qps: float = 1_000.0,
    ecdsa_single_core_sign_s: float = 15_000.0,
) -> dict[str, object]:
    """核算五万工作负载在五档 X.509-SVID 生命周期下的稳态签发率、容灾窗口与 30 s 冷启动洪峰。"""
    burst_qps = workloads / boot_burst_s
    rows: list[dict[str, float | int | str]] = []
    for ttl in ttls_s:
        renew_every = ttl * renew_frac
        steady_qps = workloads / renew_every
        grace_s = ttl * (1.0 - renew_frac)
        rows.append(
            {
                "svid_ttl_s": ttl,
                "renew_every_s": int(renew_every),
                "jitter_10pct_range_s": f"[{int(renew_every * 0.9)}, {int(renew_every * 1.1)}]",
                "steady_sign_per_s": round(steady_qps, 2),
                "control_plane_grace_min": round(grace_s / 60.0, 1),
                "boot_burst_30s_sign_per_s": round(burst_qps, 1),
                "steady_pct_of_1core_ecdsa": round((steady_qps / ecdsa_single_core_sign_s) * 100.0, 3),
            }
        )
    return {
        "renewal_tiers": rows,
        "burst_vs_aws_kms_ecc_quota_pct": round((burst_qps / aws_kms_ecc_quota_qps) * 100.0, 1),
    }


def model2_sidecar_vs_ambient_ztunnel_memory(
    pods: int = 50_000,
    sidecar_mb: float = 60.0,
    ztunnel_mb: float = 12.0,
    pods_per_node: int = 100,
) -> dict[str, float | int]:
    """对比 50,000 Pod 规模下每 Pod Envoy Sidecar（60 MB）与节点级 Istio Ambient ztunnel（12 MB/节点）内存开销。"""
    nodes = pods // pods_per_node
    sidecar_total_bytes = pods * sidecar_mb * 1e6
    sidecar_tb = sidecar_total_bytes / 1e12
    sidecar_tib = sidecar_total_bytes / (1024.0**4)

    ztunnel_total_bytes = nodes * ztunnel_mb * 1e6
    ztunnel_gb = ztunnel_total_bytes / 1e9
    reduction_x = sidecar_total_bytes / ztunnel_total_bytes
    savings_pct = (1.0 - ztunnel_total_bytes / sidecar_total_bytes) * 100.0
    return {
        "pods": pods,
        "nodes": nodes,
        "sidecar_total_tb": round(sidecar_tb, 2),
        "sidecar_total_tib": round(sidecar_tib, 2),
        "ztunnel_total_gb": round(ztunnel_gb, 2),
        "memory_reduction_x": round(reduction_x, 1),
        "memory_savings_pct": round(savings_pct, 2),
    }


def model3_spire_ca_three_stage_rotation(
    ca_ttl_hours: float = 24.0,
    leaf_svid_ttl_hours: float = 1.0,
) -> dict[str, float | bool]:
    """核算 SPIRE 上游 CA Prepare/Activate/Prune 三阶段轮换触发水线及防断流安全余量。"""
    prepare_remaining_h = min(ca_ttl_hours * 0.5, 30.0 * 24.0)
    activate_remaining_h = min(ca_ttl_hours / 6.0, 7.0 * 24.0)
    prepare_to_activate_h = prepare_remaining_h - activate_remaining_h
    prune_wait_h = 2.0 * leaf_svid_ttl_hours
    return {
        "ca_ttl_hours": ca_ttl_hours,
        "prepare_at_remaining_h": round(prepare_remaining_h, 2),
        "activate_at_remaining_h": round(activate_remaining_h, 2),
        "bundle_propagation_window_h": round(prepare_to_activate_h, 2),
        "min_prune_wait_after_activate_h": round(prune_wait_h, 2),
        "safe_overlap_for_leaves": activate_remaining_h >= prune_wait_h,
    }


def model4_federation_and_attestation_ttls() -> dict[str, int | float]:
    """核对跨云信任域联邦刷新周期、工作负载凭证与节点证明各环节生命周期边界。"""
    bundle_poll_s = 300
    jwt_svid_ttl_s = 300
    k8s_psat_ttl_s = 600
    x509_svid_ttl_s = 3600
    imdsv2_max_ttl_s = 21600
    return {
        "federation_bundle_poll_s": bundle_poll_s,
        "jwt_svid_default_ttl_s": jwt_svid_ttl_s,
        "k8s_psat_max_ttl_s": k8s_psat_ttl_s,
        "x509_svid_default_ttl_s": x509_svid_ttl_s,
        "imdsv2_max_session_ttl_s": imdsv2_max_ttl_s,
        "x509_to_jwt_ttl_ratio": x509_svid_ttl_s // jwt_svid_ttl_s,
        "max_federation_disconnect_convergence_s": bundle_poll_s,
    }


def run_all() -> dict[str, object]:
    return {
        "model1_spiffe_svid_renewal_table": model1_spiffe_svid_renewal_table(),
        "model2_sidecar_vs_ambient_ztunnel_memory": model2_sidecar_vs_ambient_ztunnel_memory(),
        "model3_spire_ca_three_stage_rotation": model3_spire_ca_three_stage_rotation(),
        "model4_federation_and_attestation_ttls": model4_federation_and_attestation_ttls(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_spiffe_svid_renewal_table"]
    tiers = m1["renewal_tiers"]
    assert tiers[0]["steady_sign_per_s"] == 333.33 and tiers[0]["control_plane_grace_min"] == 2.5
    assert tiers[1]["steady_sign_per_s"] == 111.11 and tiers[1]["control_plane_grace_min"] == 7.5
    assert tiers[2]["steady_sign_per_s"] == 55.56 and tiers[2]["control_plane_grace_min"] == 15.0
    assert tiers[3]["steady_sign_per_s"] == 27.78 and tiers[3]["control_plane_grace_min"] == 30.0
    assert tiers[3]["jitter_10pct_range_s"] == "[1620, 1980]"
    assert tiers[3]["boot_burst_30s_sign_per_s"] == 1666.7
    assert tiers[4]["steady_sign_per_s"] == 13.89 and tiers[4]["control_plane_grace_min"] == 60.0
    assert m1["burst_vs_aws_kms_ecc_quota_pct"] == 166.7

    m2 = res["model2_sidecar_vs_ambient_ztunnel_memory"]
    assert m2["sidecar_total_tb"] == 3.0
    assert m2["sidecar_total_tib"] == 2.73
    assert m2["ztunnel_total_gb"] == 6.0
    assert m2["memory_reduction_x"] == 500.0

    m3 = res["model3_spire_ca_three_stage_rotation"]
    assert m3["prepare_at_remaining_h"] == 12.0
    assert m3["activate_at_remaining_h"] == 4.0
    assert m3["safe_overlap_for_leaves"] is True

    m4 = res["model4_federation_and_attestation_ttls"]
    assert m4["x509_to_jwt_ttl_ratio"] == 12
    assert m4["max_federation_disconnect_convergence_s"] == 300

    print("SELFTEST PASS: all 4 SEC-07 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-07 calculation models")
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
