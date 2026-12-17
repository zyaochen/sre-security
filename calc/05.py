#!/usr/bin/env python3
"""SEC-05 calculation models: KMS DEK cache & cold-boot burst, KEK rewrap vs full rewrite, Shamir 3-of-5 recovery, and crypto limits.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/05-kms-hsm-envelope.md.
"""
from __future__ import annotations

import argparse
import itertools
import json
import sys


def model1_dek_cache_steady_and_cold_burst(
    crypto_ops_per_s: float = 500_000.0,
    instances: int = 4_000,
    dek_ttl_s: float = 300.0,
    kms_quota_qps: float = 1_500.0,
    goroutines_per_pod: int = 50,
) -> list[dict[str, float | int | str | bool]]:
    """核算无缓存直调、300 s 本地缓存稳态、2 s 同步冷启动、无 Singleflight 放大与 60 s 抖动冷启动的 KMS 水位。"""
    steady_qps = min(crypto_ops_per_s, instances / dek_ttl_s)
    burst_2s = instances / 2.0
    burst_2s_no_sf = burst_2s * goroutines_per_pod
    burst_60s = instances / 60.0

    rows_data = [
        ("无本地 DEK 缓存直调 KMS", crypto_ops_per_s),
        ("本地 300 s DEK 缓存稳态（4,000 Pod）", steady_qps),
        ("全量 2 s 同步冷启动（带 Singleflight）", burst_2s),
        ("全量 2 s 同步冷启动（无 Singleflight × 50 协程）", burst_2s_no_sf),
        ("60 s 随机抖动冷启动（带 Singleflight）", burst_60s),
    ]
    rows: list[dict[str, float | int | str | bool]] = []
    for label, qps in rows_data:
        quota_pct = (qps / kms_quota_qps) * 100.0
        rows.append(
            {
                "scenario": label,
                "kms_qps": round(qps, 2),
                "reduction_vs_direct_x": round(crypto_ops_per_s / qps, 1),
                "quota_util_pct": round(quota_pct, 1),
                "throttled": qps > kms_quota_qps,
            }
        )
    return rows


def model2_kek_rotation_full_vs_rewrap(
    dataset_pb: float = 10.0,
    object_count: int = 100_000_000,
    edek_bytes: int = 32,
    rewrite_gb_s: float = 10.0,
    rewrap_qps: float = 5_000.0,
) -> list[dict[str, float | int | str]]:
    """对比 10 PB / 1 亿对象在 KEK v1->v2 轮换时的全量重写、惰性双读与 ReEncrypt 信封重包装耗时。"""
    full_sec = (dataset_pb * 1e15) / (rewrite_gb_s * 1e9)  # 1,000,000 s
    full_days = full_sec / 86400.0  # 11.57 d (~11.6 d)

    rewrap_sec = object_count / rewrap_qps  # 20,000 s
    rewrap_hours = rewrap_sec / 3600.0  # 5.56 h
    key_payload_gb = (object_count * edek_bytes) / 1e9  # 3.2 GB

    return [
        {
            "path": "路径①：10 PB 全量密文拉回重加密（10 GB/s）",
            "duration_sec": round(full_sec, 1),
            "duration_hours": round(full_sec / 3600.0, 2),
            "duration_days": round(full_days, 1),
            "data_moved_gb": round(dataset_pb * 1e6, 1),
            "speedup_vs_full_x": 1.0,
        },
        {
            "path": "路径②：惰性双读 + 新写切 v2（v1 未泄露时）",
            "duration_sec": 0.0,
            "duration_hours": 0.0,
            "duration_days": 0.0,
            "data_moved_gb": 0.0,
            "speedup_vs_full_x": 0.0,
        },
        {
            "path": "路径③：ReEncrypt 信封头重包装（1 亿 × 32 B @ 5,000 QPS）",
            "duration_sec": round(rewrap_sec, 1),
            "duration_hours": round(rewrap_hours, 2),
            "duration_days": round(rewrap_sec / 86400.0, 3),
            "data_moved_gb": round(key_payload_gb, 2),
            "speedup_vs_full_x": round(full_sec / rewrap_sec, 1),
        },
    ]


def model3_shamir_secret_sharing_3of5() -> dict[str, object]:
    """在有限域 F_p 上验证 Shamir 3-of-5 门限秘密共享与拉格朗日插值冷解封 256-bit HMK。"""
    # 取大于 2^256 的素数 p = 2^257 - 93（经验证为素数）
    p = (1 << 257) - 93
    secret_hmk = 0xA3F19C48E72B501D88426709AB12CD34EF567890123456789ABCDEF012345678
    # 确定性演示多项式 f(x) = S + a1*x + a2*x^2 (mod p)，阶 k-1 = 2
    a1 = 0x1B2C3D4E5F60718293A4B5C6D7E8F90123456789ABCDEF0123456789ABCDEF01
    a2 = 0x9F8E7D6C5B4A39281706F5E4D3C2B1A0FEDCBA9876543210FEDCBA9876543210

    def eval_poly(x: int) -> int:
        return (secret_hmk + a1 * x + a2 * x * x) % p

    shares = [(x, eval_poly(x)) for x in range(1, 6)]

    def lagrange_at_zero(subset: list[tuple[int, int]]) -> int:
        acc = 0
        for j, (xj, yj) in enumerate(subset):
            num = 1
            den = 1
            for m, (xm, _) in enumerate(subset):
                if m == j:
                    continue
                num = (num * (-xm)) % p
                den = (den * (xj - xm)) % p
            acc = (acc + yj * num * pow(den, -1, p)) % p
        return acc

    combos_3 = list(itertools.combinations(shares, 3))
    all_3_exact = all(lagrange_at_zero(list(c)) == secret_hmk for c in combos_3)
    two_share_guess = lagrange_at_zero(shares[:2])
    return {
        "threshold_k": 3,
        "total_shares_n": 5,
        "hmk_bits": 256,
        "combinations_tested": len(combos_3),
        "all_3of5_recover_exact_hmk": all_3_exact,
        "two_shares_fail_recovery": two_share_guess != secret_hmk,
    }


def model4_dek_cache_crypto_limits() -> dict[str, object]:
    """核对本地缓存 DEK 的加密消息上限（2^20 vs NIST 2^32）、字节上限（64 GiB）与密钥承诺碰撞界（2^128）。"""
    sp800_38d_limit = 1 << 32
    recommended_max_msgs = 1 << 20
    max_bytes_gib = 64
    commitment_bits = 256
    commitment_birthday_bits = commitment_bits // 2
    return {
        "sp800_38d_random_nonce_limit": sp800_38d_limit,
        "recommended_max_messages_encrypted": recommended_max_msgs,
        "safety_margin_vs_sp800_38d_x": sp800_38d_limit // recommended_max_msgs,
        "max_bytes_encrypted_gib": max_bytes_gib,
        "key_commitment_bits": commitment_bits,
        "key_commitment_collision_bound_bits": commitment_birthday_bits,
    }


def run_all() -> dict[str, object]:
    return {
        "model1_dek_cache_steady_and_cold_burst": model1_dek_cache_steady_and_cold_burst(),
        "model2_kek_rotation_full_vs_rewrap": model2_kek_rotation_full_vs_rewrap(),
        "model3_shamir_secret_sharing_3of5": model3_shamir_secret_sharing_3of5(),
        "model4_dek_cache_crypto_limits": model4_dek_cache_crypto_limits(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_dek_cache_steady_and_cold_burst"]
    assert m1[1]["kms_qps"] == 13.33 and m1[1]["reduction_vs_direct_x"] == 37500.0
    assert m1[2]["kms_qps"] == 2000.0 and m1[2]["quota_util_pct"] == 133.3 and m1[2]["throttled"] is True
    assert m1[3]["kms_qps"] == 100000.0
    assert m1[4]["kms_qps"] == 66.67 and m1[4]["quota_util_pct"] == 4.4 and m1[4]["throttled"] is False

    m2 = res["model2_kek_rotation_full_vs_rewrap"]
    assert m2[0]["duration_days"] == 11.6
    assert m2[2]["duration_hours"] == 5.56
    assert m2[2]["data_moved_gb"] == 3.2
    assert m2[2]["speedup_vs_full_x"] == 50.0

    m3 = res["model3_shamir_secret_sharing_3of5"]
    assert m3["combinations_tested"] == 10
    assert m3["all_3of5_recover_exact_hmk"] is True
    assert m3["two_shares_fail_recovery"] is True

    m4 = res["model4_dek_cache_crypto_limits"]
    assert m4["safety_margin_vs_sp800_38d_x"] == 4096
    assert m4["key_commitment_collision_bound_bits"] == 128

    print("SELFTEST PASS: all 4 SEC-05 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-05 calculation models")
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
