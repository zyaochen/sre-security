#!/usr/bin/env python3
"""SEC-01 calculation models: Engineering cryptography bounds, entropy, ECDSA nonce reuse, and PQC handshake sizing.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/01-crypto-primitives-pitfalls.md.
"""
from __future__ import annotations

import argparse
import json
import math
import sys


def model1_nonce_birthday_and_key_rotation(
    target_prob: float = 2.0**-32,
    cluster_write_qps: float = 50_000.0,
) -> dict[str, object]:
    """核算 96-bit / 64-bit / 192-bit 随机 Nonce 生日碰撞概率、NIST 安全上限与静态共享 DEK 存活时长。"""
    rows_96: list[dict[str, float | int | str]] = []
    space_96 = math.ldexp(1.0, 96)
    q_max_96 = math.floor(math.sqrt(-2.0 * space_96 * math.log1p(-target_prob)))
    for exp in (30, 31, 32, 33, 34):
        q = 1 << exp
        lam = (q * (q - 1)) / (2.0 * space_96)
        prob = -math.expm1(-lam)
        rows_96.append(
            {
                "exponent": f"2^{exp}",
                "encryptions": q,
                "collision_prob": prob,
                "collision_prob_1e_10": round(prob * 1e10, 3),
                "log2_prob": round(math.log2(prob), 2),
                "q_max_at_2e_32": q_max_96,
                "within_sp800_38d_limit": q <= (1 << 32),
            }
        )

    bit_comparison: list[dict[str, float | int | str]] = []
    q_ref = 1 << 32
    for label, bits in (
        ("64-bit 旧式块密码随机 IV（3DES/Blowfish）", 64),
        ("96-bit AES-GCM 随机 Nonce", 96),
        ("192-bit XChaCha20-Poly1305 随机 Nonce", 192),
    ):
        space = math.ldexp(1.0, bits)
        lam = (q_ref * (q_ref - 1)) / (2.0 * space)
        prob = -math.expm1(-lam)
        q_max = math.floor(math.sqrt(-2.0 * space * math.log1p(-target_prob)))
        bit_comparison.append(
            {
                "scheme": label,
                "nonce_bits": bits,
                "prob_at_2_32": prob,
                "log2_prob_at_2_32": round(math.log2(prob), 2),
                "safe_q_max": q_max,
            }
        )

    hours_to_2_32 = (1 << 32) / cluster_write_qps / 3600.0
    return {
        "aes_gcm_96bit_curve": rows_96,
        "nonce_width_comparison": bit_comparison,
        "static_shared_dek_exhaustion": {
            "cluster_write_qps": cluster_write_qps,
            "sp800_38d_limit_ops": 1 << 32,
            "hours_to_limit": round(hours_to_2_32, 2),
        },
    }


def model2_credential_entropy_and_crack_time() -> list[dict[str, float | int | str]]:
    """核算 CVE-2008-0166 15-bit 退化、8 位人工口令、12 位短串与 22 位机器 Token 的香农熵及期望穷举耗时。"""
    profiles = [
        ("CVE-2008-0166 Debian OpenSSL PID 熵退化", 15, 2, 1e9),
        ("8 位大小写字母+数字人工密码（A=62, 100 GH/s）", 8, 62, 1e11),
        ("12 位 Base64 随机短串（A=64, 1 TH/s）", 12, 64, 1e12),
        ("22 位 Base64URL 机器 API Token（A=64, 1 TH/s）", 22, 64, 1e12),
    ]
    rows: list[dict[str, float | int | str]] = []
    for label, length, alpha, rate in profiles:
        bits = length * math.log2(alpha)
        mean_s = math.pow(2.0, bits - 1.0) / rate
        mean_min = mean_s / 60.0
        mean_yrs = mean_s / (365.25 * 86400.0)
        rows.append(
            {
                "profile": label,
                "length": length,
                "alphabet_size": alpha,
                "guesses_per_sec": rate,
                "entropy_bits": round(bits, 2),
                "mean_crack_sec": mean_s,
                "mean_crack_min": round(mean_min, 2) if mean_min < 1e9 else mean_min,
                "mean_crack_years": round(mean_yrs, 2) if mean_yrs < 1e9 else mean_yrs,
                "meets_nist_128bit": bits >= 128.0,
            }
        )
    return rows


def model3_ecdsa_nonce_reuse_recovery() -> dict[str, object]:
    """复现 ECDSA 随机数 k 复用时的两步模逆私钥反解，并对比五种非对称签名的尺寸与单核吞吐。"""
    # 使用 NIST P-256 素数阶 n 与确定性演示参数验证两步模逆消元公式
    n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    d_true = 0x5E51A1C4B89D72F0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF1
    k_reused = 0x0A1B2C3D4E5F60718293A4B5C6D7E8F90123456789ABCDEF0123456789ABCDEF
    r = 0x7C9E1B3A5D7F902468ACE013579BDF2468ACE013579BDF2468ACE013579BDF11 % n
    z1 = 0x111122223333444455556666777788889999AAAABBBBCCCCDDDDEEEEFFFF0001 % n
    z2 = 0x9999888877776666555544443333222211110000FFFFEEEEDDDDCCCCBBBBAAAA % n

    k_inv = pow(k_reused, -1, n)
    s1 = (k_inv * (z1 + r * d_true)) % n
    s2 = (k_inv * (z2 + r * d_true)) % n

    k_recovered = ((z1 - z2) * pow((s1 - s2) % n, -1, n)) % n
    d_recovered = (((s1 * k_recovered) - z1) * pow(r, -1, n)) % n

    schemes = [
        ("RSA-2048", 256, 256, 1_200, 38_000, False),
        ("RSA-3072", 384, 384, 380, 18_000, False),
        ("ECDSA P-256（随机 k）", 64, 64, 28_000, 11_000, False),
        ("ECDSA P-256（RFC 6979）", 64, 64, 26_000, 11_000, True),
        ("Ed25519（RFC 8032）", 32, 64, 62_000, 21_000, True),
    ]
    scheme_rows: list[dict[str, float | int | str | bool]] = []
    rsa2048_sign = 1_200
    for name, pub_b, sig_b, sign_ops, verify_ops, det in schemes:
        scheme_rows.append(
            {
                "scheme": name,
                "pubkey_bytes": pub_b,
                "signature_bytes": sig_b,
                "sign_ops_per_sec": sign_ops,
                "verify_ops_per_sec": verify_ops,
                "sign_speedup_vs_rsa2048": round(sign_ops / rsa2048_sign, 2),
                "deterministic_nonce": det,
            }
        )

    return {
        "ecdsa_reuse_proof": {
            "curve_order_bits": n.bit_length(),
            "k_recovered_exact": k_recovered == k_reused,
            "private_key_recovered_exact": d_recovered == d_true,
        },
        "signature_schemes": scheme_rows,
    }


def model4_pqc_handshake_iw10_budget(
    base_hs_bytes: int = 2200,
    mss_bytes: int = 1460,
    iw_segments: int = 10,
) -> list[dict[str, float | int | str]]:
    """核算经典 X25519、X25519+ML-KEM768、ML-KEM1024 与全量 ML-DSA-65 证书链的握手字节与 IW10 分段开销。"""
    tiers = [
        ("经典基线：X25519 + 两级 ECDSA P-256", 0),
        ("生产推荐：混合 X25519+ML-KEM768（1184+1088 B）", 1184 + 1088),
        ("高安全参照：ML-KEM1024 份额（1568+1568 B）", 1568 + 1568),
        ("激进全后量子链：混合 KEM + 三级 ML-DSA-65", 13200),
    ]
    iw_bytes = mss_bytes * iw_segments
    rows: list[dict[str, float | int | str]] = []
    for label, extra_b in tiers:
        total_b = base_hs_bytes + extra_b
        segs = math.ceil(total_b / mss_bytes)
        extra_rtts = max(0, math.ceil(segs / iw_segments) - 1)
        rows.append(
            {
                "profile": label,
                "base_bytes": base_hs_bytes,
                "pqc_extra_bytes": extra_b,
                "total_bytes": total_b,
                "amp_factor": round(total_b / base_hs_bytes, 2),
                "tcp_segments": segs,
                "iw10_budget_bytes": iw_bytes,
                "extra_iw10_rtts": extra_rtts,
            }
        )
    return rows


def run_all() -> dict[str, object]:
    return {
        "model1_nonce_birthday_and_key_rotation": model1_nonce_birthday_and_key_rotation(),
        "model2_credential_entropy_and_crack_time": model2_credential_entropy_and_crack_time(),
        "model3_ecdsa_nonce_reuse_recovery": model3_ecdsa_nonce_reuse_recovery(),
        "model4_pqc_handshake_iw10_budget": model4_pqc_handshake_iw10_budget(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_nonce_birthday_and_key_rotation"]
    curve = m1["aes_gcm_96bit_curve"]
    assert curve[0]["collision_prob_1e_10"] == 0.073
    assert curve[1]["collision_prob_1e_10"] == 0.291
    assert curve[2]["collision_prob_1e_10"] == 1.164
    assert curve[2]["log2_prob"] == -33.0
    assert curve[2]["q_max_at_2e_32"] == 6_074_001_000
    assert curve[3]["collision_prob_1e_10"] == 4.657
    assert curve[4]["collision_prob_1e_10"] == 18.626
    cmp_rows = m1["nonce_width_comparison"]
    assert cmp_rows[0]["safe_q_max"] == 92_681
    assert abs(cmp_rows[0]["prob_at_2_32"] - 0.3935) < 1e-4
    assert m1["static_shared_dek_exhaustion"]["hours_to_limit"] == 23.86

    m2 = res["model2_credential_entropy_and_crack_time"]
    assert m2[0]["entropy_bits"] == 15.0
    assert abs(m2[0]["mean_crack_sec"] - 1.6384e-5) < 1e-8
    assert m2[1]["entropy_bits"] == 47.63
    assert m2[1]["mean_crack_min"] == 18.2
    assert m2[2]["entropy_bits"] == 72.0
    assert m2[2]["mean_crack_years"] == 74.82
    assert m2[3]["entropy_bits"] == 132.0
    assert m2[3]["meets_nist_128bit"] is True

    m3 = res["model3_ecdsa_nonce_reuse_recovery"]
    assert m3["ecdsa_reuse_proof"]["k_recovered_exact"] is True
    assert m3["ecdsa_reuse_proof"]["private_key_recovered_exact"] is True
    assert m3["signature_schemes"][2]["sign_speedup_vs_rsa2048"] == 23.33
    assert m3["signature_schemes"][4]["pubkey_bytes"] == 32

    m4 = res["model4_pqc_handshake_iw10_budget"]
    assert m4[0]["total_bytes"] == 2200 and m4[0]["tcp_segments"] == 2 and m4[0]["extra_iw10_rtts"] == 0
    assert m4[1]["total_bytes"] == 4472 and m4[1]["amp_factor"] == 2.03 and m4[1]["tcp_segments"] == 4
    assert m4[2]["total_bytes"] == 5336 and m4[2]["amp_factor"] == 2.43 and m4[2]["extra_iw10_rtts"] == 0
    assert m4[3]["total_bytes"] == 15400 and m4[3]["amp_factor"] == 7.0 and m4[3]["tcp_segments"] == 11
    assert m4[3]["extra_iw10_rtts"] == 1

    print("SELFTEST PASS: all 4 SEC-01 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-01 calculation models")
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
