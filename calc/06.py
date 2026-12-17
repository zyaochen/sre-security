#!/usr/bin/env python3
"""SEC-06 calculation models: Stateless JWT exposure vs IdP QPS, JWKS unknown-kid cooldown, key rotation grace, and PKCE/TOTP windows.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/06-authn-oidc-token.md.
"""
from __future__ import annotations

import argparse
import json
import math
import sys


def model1_jwt_ttl_tradeoff_curve(
    active_users: int = 300_000,
    req_qps: float = 150_000.0,
    verifier_nodes: int = 200,
    jwks_ttl_s: float = 600.0,
    ttls_s: tuple[int, ...] = (60, 300, 900, 1800, 3600),
) -> list[dict[str, float | int | str]]:
    """核算五档 JWT TTL 下平均暴露窗口、IdP 控制面 QPS 与相对逐请求 Introspection 的降载比。"""
    jwks_steady_qps = verifier_nodes / jwks_ttl_s
    rows: list[dict[str, float | int | str]] = []
    for ttl in ttls_s:
        mean_exp = ttl / 2.0
        refresh_qps = active_users / float(ttl)
        idp_qps = refresh_qps + jwks_steady_qps
        reduction = req_qps / idp_qps
        rows.append(
            {
                "access_ttl_s": ttl,
                "mean_exposure_s": round(mean_exp, 1),
                "token_refresh_qps": round(refresh_qps, 2),
                "jwks_steady_qps": round(jwks_steady_qps, 2),
                "idp_total_qps": round(idp_qps, 2),
                "reduction_vs_introspection_x": round(reduction, 1),
            }
        )
    return rows


def model2_jwks_unknown_kid_cooldown(
    verifier_nodes: int = 200,
    jwks_ttl_s: float = 600.0,
    cooldown_s: float = 60.0,
    attack_qps: float = 5_000.0,
    stale_if_error_s: float = 86_400.0,
) -> dict[str, float | int]:
    """核算随机未知 kid 洪泛攻击在无保护 vs Singleflight+60 s 冷却窗下的 IdP 回源峰值与削减比。"""
    steady_qps = verifier_nodes / jwks_ttl_s
    capped_max_qps = verifier_nodes / cooldown_s
    return {
        "steady_jwks_qps": round(steady_qps, 2),
        "unprotected_attack_qps": round(attack_qps, 1),
        "protected_cooldown_max_qps": round(capped_max_qps, 2),
        "attack_amplification_vs_steady_x": round(attack_qps / steady_qps, 1),
        "cooldown_suppression_x": round(attack_qps / capped_max_qps, 1),
        "stale_if_error_hours": round(stale_if_error_s / 3600.0, 1),
    }


def model3_signing_key_rotation_retire_window(
    jwt_ttl_s: float = 300.0,
    jwks_ttl_s: float = 600.0,
    routine_hours: float = 24.0,
) -> dict[str, float]:
    """核算零断流非对称签名密钥轮换的最小旧钥保留下界（双倍周期）与常规预热时长。"""
    min_retire_s = 2.0 * max(jwt_ttl_s, jwks_ttl_s)
    return {
        "jwt_ttl_s": jwt_ttl_s,
        "jwks_ttl_s": jwks_ttl_s,
        "min_emergency_retire_s": min_retire_s,
        "min_emergency_retire_min": round(min_retire_s / 60.0, 1),
        "routine_prepublish_and_retire_s": routine_hours * 3600.0,
        "routine_prepublish_and_retire_h": routine_hours,
    }


def model4_pkce_s256_and_aitm_window(
    verifier_bytes: int = 32,
    totp_digits: int = 6,
    totp_step_s: float = 30.0,
    aitm_relay_ms: float = 200.0,
) -> dict[str, float | int]:
    """核算 PKCE S256 熵度与无填充 Base64url 长度，以及 TOTP 30 s 窗口相对 200 ms AiTM 反向代理的脆弱裕量。"""
    verifier_bits = verifier_bytes * 8
    b64url_len = math.ceil(verifier_bytes * 4 / 3)
    sha256_b64url_len = math.ceil(32 * 4 / 3)
    totp_entropy_bits = math.log2(10**totp_digits)
    aitm_fraction_pct = ((aitm_relay_ms / 1000.0) / totp_step_s) * 100.0
    return {
        "pkce_verifier_bits": verifier_bits,
        "pkce_verifier_chars": b64url_len,
        "pkce_challenge_chars": sha256_b64url_len,
        "totp_entropy_bits": round(totp_entropy_bits, 2),
        "totp_window_s": totp_step_s,
        "aitm_relay_s": round(aitm_relay_ms / 1000.0, 3),
        "aitm_fraction_of_totp_window_pct": round(aitm_fraction_pct, 2),
    }


def run_all() -> dict[str, object]:
    return {
        "model1_jwt_ttl_tradeoff_curve": model1_jwt_ttl_tradeoff_curve(),
        "model2_jwks_unknown_kid_cooldown": model2_jwks_unknown_kid_cooldown(),
        "model3_signing_key_rotation_retire_window": model3_signing_key_rotation_retire_window(),
        "model4_pkce_s256_and_aitm_window": model4_pkce_s256_and_aitm_window(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_jwt_ttl_tradeoff_curve"]
    assert m1[0]["mean_exposure_s"] == 30.0 and m1[0]["idp_total_qps"] == 5000.33 and m1[0]["reduction_vs_introspection_x"] == 30.0
    assert m1[1]["mean_exposure_s"] == 150.0 and m1[1]["idp_total_qps"] == 1000.33 and m1[1]["reduction_vs_introspection_x"] == 150.0
    assert m1[2]["mean_exposure_s"] == 450.0 and m1[2]["idp_total_qps"] == 333.67 and m1[2]["reduction_vs_introspection_x"] == 449.6
    assert m1[3]["mean_exposure_s"] == 900.0 and m1[3]["idp_total_qps"] == 167.0 and m1[3]["reduction_vs_introspection_x"] == 898.2
    assert m1[4]["mean_exposure_s"] == 1800.0 and m1[4]["idp_total_qps"] == 83.67 and m1[4]["reduction_vs_introspection_x"] == 1792.8

    m2 = res["model2_jwks_unknown_kid_cooldown"]
    assert m2["steady_jwks_qps"] == 0.33
    assert m2["protected_cooldown_max_qps"] == 3.33
    assert m2["cooldown_suppression_x"] == 1500.0
    assert m2["stale_if_error_hours"] == 24.0

    m3 = res["model3_signing_key_rotation_retire_window"]
    assert m3["min_emergency_retire_s"] == 1200.0
    assert m3["routine_prepublish_and_retire_h"] == 24.0

    m4 = res["model4_pkce_s256_and_aitm_window"]
    assert m4["pkce_verifier_bits"] == 256
    assert m4["pkce_verifier_chars"] == 43
    assert m4["pkce_challenge_chars"] == 43
    assert m4["aitm_fraction_of_totp_window_pct"] == 0.67

    print("SELFTEST PASS: all 4 SEC-06 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-06 calculation models")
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
