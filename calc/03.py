#!/usr/bin/env python3
"""SEC-03 calculation models: OCSP stapling storm, Hard-Fail availability & CT Merkle proof, CRLite cascade sizing, and PKI incidents.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/03-pki-ca-revocation.md.
"""
from __future__ import annotations

import argparse
import json
import math
import sys


def model1_ocsp_stapling_storm(
    handshake_qps: float = 200_000.0,
    edge_nodes: int = 500,
    certs_per_node: int = 200,
    refresh_s: float = 3600.0,
) -> list[dict[str, float | int | str]]:
    """核算 200,000 QPS 握手下四档 OCSP Stapling 命中率对应的源站回源 QPS 与放大倍数。"""
    base_refresh = (edge_nodes * certs_per_node) / refresh_s  # 27.777...
    tiers = [
        ("100.0% 预热命中（500 节点 × 200 证书）", 100.0, edge_nodes, certs_per_node),
        ("99.5% 命中（0.5% 漏装订穿透）", 99.5, edge_nodes, certs_per_node),
        ("95.0% 命中（5.0% 漏装订穿透）", 95.0, edge_nodes, certs_per_node),
        ("0.0% 未启用 Stapling（客户端直连回源）", 0.0, 0, 1),
    ]
    rows: list[dict[str, float | int | str]] = []
    for label, hit_pct, nodes, certs in tiers:
        leak_qps = handshake_qps * (1.0 - hit_pct / 100.0)
        ref_qps = (nodes * certs) / refresh_s
        tot_qps = leak_qps + ref_qps
        reduction = handshake_qps / tot_qps
        amp_vs_100 = tot_qps / base_refresh
        rows.append(
            {
                "tier": label,
                "stapling_hit_pct": hit_pct,
                "leak_qps": round(leak_qps, 1),
                "staple_refresh_qps": round(ref_qps, 2),
                "responder_total_qps": round(tot_qps, 1),
                "reduction_factor": round(reduction, 1),
                "amplification_vs_100pct": round(amp_vs_100, 1),
            }
        )
    return rows


def model2_hard_fail_availability_and_ct_merkle_proof(
    gateway_avail: float = 0.9999,
    ocsp_avail: float = 0.999,
    ct_log_entries_exp: int = 27,
    hash_bytes: int = 32,
) -> dict[str, object]:
    """核算 (A) 启用 OCSP Hard-Fail 串联外部源站后的可用性折损，以及 (B) RFC 6962 CT Merkle 包含证明字节大小。"""
    serial_avail = gateway_avail * ocsp_avail
    minutes_per_year = 365.25 * 24.0 * 60.0
    gw_downtime_min = (1.0 - gateway_avail) * minutes_per_year
    serial_downtime_min = (1.0 - serial_avail) * minutes_per_year

    n_certs = 1 << ct_log_entries_exp
    proof_hashes = math.ceil(math.log2(n_certs))
    proof_bytes = proof_hashes * hash_bytes
    return {
        "hard_fail_availability": {
            "gateway_avail": gateway_avail,
            "ocsp_avail": ocsp_avail,
            "serial_avail_pct": round(serial_avail * 100.0, 2),
            "gateway_downtime_min_per_yr": round(gw_downtime_min, 1),
            "serial_downtime_min_per_yr": round(serial_downtime_min, 1),
        },
        "ct_merkle_inclusion_proof": {
            "tree_size": n_certs,
            "tree_size_label": f"2^{ct_log_entries_exp}",
            "proof_hash_count": proof_hashes,
            "hash_bytes": hash_bytes,
            "proof_bytes": proof_bytes,
        },
    }


def model3_crlite_cascade_bloom_compression(
    valid_certs: int = 30_000_000,
    revoked_certs: int = 1_000_000,
    layer1_fpr: float = 0.10,
    subsequent_fpr: float = 0.25,
) -> dict[str, object]:
    """按级联布隆过滤器逐层衰减推导全网吊销状态压缩体积，对照正文 CRLite 原型与全量 CRL 量级。"""
    ln2 = math.log(2.0)
    layers: list[dict[str, float | int | str]] = []
    # Layer 1 装入全部已吊销集合 R，随后拿 S 扫描得误伤子集；交替迭代至残差集合清空
    current_in = float(revoked_certs)
    current_check = float(valid_certs)
    total_bits = 0.0
    level = 1
    while current_in >= 1.0 and level <= 16:
        fpr = layer1_fpr if level == 1 else subsequent_fpr
        bits = -current_in * math.log(fpr) / (ln2 * ln2)
        total_bits += bits
        next_in = current_check * fpr
        layers.append(
            {
                "layer": level,
                "role": "R(吊销黑名单)" if level % 2 == 1 else "S_fp(正常白名单纠偏)",
                "elements_inserted": int(round(current_in)),
                "target_fpr": fpr,
                "size_mb": round(bits / 8.0 / 1e6, 3),
            }
        )
        current_check = current_in
        current_in = next_in
        level += 1

    cascade_mb = total_bits / 8.0 / 1e6
    return {
        "valid_certs": valid_certs,
        "revoked_certs": revoked_certs,
        "cascade_layers": len(layers),
        "total_cascade_mb": round(cascade_mb, 2),
        "paper_benchmarks": {
            "imc2015_median_crl_kb": 51,
            "imc2015_max_crl_mb": 76,
            "crlite_paper_full_mb": 10.0,
            "crlite_paper_daily_delta_kb": 580,
            "mozilla_2020_compressed_ratio": round(300.0 / 1.0, 1),
        },
        "layers": layers,
    }


def model4_public_pki_incident_scale() -> dict[str, object]:
    """核对正文公开 PKI 大规模吊销事件的关键规模指标（Let's Encrypt 2020-03 CAA 与 DigiCert 2024-07 DCV）。"""
    le_total = 3_048_289
    le_revoked_replaced = 1_706_505
    le_revoked_caa_forbid = 445
    le_revoked_total = le_revoked_replaced + le_revoked_caa_forbid
    le_unrevoked = le_total - le_revoked_total

    dc_certs = 83_267
    dc_customers = 6_807
    return {
        "lets_encrypt_2020_caa_bug": {
            "affected_active_certs": le_total,
            "revoked_by_deadline": le_revoked_total,
            "revoked_pct": round(le_revoked_total / le_total * 100.0, 2),
            "left_to_expire_naturally": le_unrevoked,
            "compliance_deadline_days": 5,
        },
        "digicert_2024_dcv_bug": {
            "affected_certs": dc_certs,
            "affected_customers": dc_customers,
            "avg_certs_per_customer": round(dc_certs / dc_customers, 2),
            "baseline_revocation_hours": 24,
        },
    }


def run_all() -> dict[str, object]:
    return {
        "model1_ocsp_stapling_storm": model1_ocsp_stapling_storm(),
        "model2_hard_fail_availability_and_ct_merkle_proof": model2_hard_fail_availability_and_ct_merkle_proof(),
        "model3_crlite_cascade_bloom_compression": model3_crlite_cascade_bloom_compression(),
        "model4_public_pki_incident_scale": model4_public_pki_incident_scale(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_ocsp_stapling_storm"]
    assert m1[0]["responder_total_qps"] == 27.8
    assert m1[0]["reduction_factor"] == 7200.0
    assert m1[1]["responder_total_qps"] == 1027.8
    assert m1[1]["reduction_factor"] == 194.6
    assert m1[2]["responder_total_qps"] == 10027.8
    assert m1[2]["reduction_factor"] == 19.9
    assert m1[2]["amplification_vs_100pct"] == 361.0
    assert m1[3]["responder_total_qps"] == 200000.0

    m2 = res["model2_hard_fail_availability_and_ct_merkle_proof"]
    assert m2["hard_fail_availability"]["serial_avail_pct"] == 99.89
    assert m2["ct_merkle_inclusion_proof"]["proof_hash_count"] == 27
    assert m2["ct_merkle_inclusion_proof"]["proof_bytes"] == 864

    m3 = res["model3_crlite_cascade_bloom_compression"]
    assert m3["cascade_layers"] >= 8
    assert m3["total_cascade_mb"] < 5.0
    assert m3["paper_benchmarks"]["crlite_paper_full_mb"] == 10.0

    m4 = res["model4_public_pki_incident_scale"]
    assert m4["lets_encrypt_2020_caa_bug"]["revoked_by_deadline"] == 1_706_950
    assert m4["lets_encrypt_2020_caa_bug"]["left_to_expire_naturally"] > 1_000_000
    assert m4["digicert_2024_dcv_bug"]["avg_certs_per_customer"] == 12.23

    print("SELFTEST PASS: all 4 SEC-03 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-03 calculation models")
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
