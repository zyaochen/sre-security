#!/usr/bin/env python3
"""SEC-14 calculation models: KMS v1 vs v2 etcd cold-start storm, Bound SA token renewal, API Server boolean chain, and IMDSv2 TTL=1.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/14-k8s-controlplane-security.md.
"""
from __future__ import annotations

import argparse
import json
import sys


def model1_kms_v1_vs_v2_cold_start_storm(
    secrets_count: int = 12_000,
    apiservers: int = 3,
    assumed_ttl_s: float = 300.0,
    kms_quota_qps: float = 1_500.0,
) -> dict[str, object]:
    """对比 3 台 API Server 冷加载 12,000 Secret 时，KMS v1（36,000 DEK / 10 s）与 KMS v2（3 Seed DEK / 3 s）的配额冲击。"""
    v1_deks = apiservers * secrets_count
    v1_steady = v1_deks / assumed_ttl_s
    v1_burst = v1_deks / 10.0

    v2_deks = apiservers
    v2_steady = v2_deks / assumed_ttl_s
    v2_burst = v2_deks / 3.0

    return {
        "kms_v1": {
            "deks_unwrapped": v1_deks,
            "steady_qps": round(v1_steady, 2),
            "reduction_vs_uncached_x": round(secrets_count / v1_steady, 1),
            "cold_burst_qps": round(v1_burst, 1),
            "quota_pct": round((v1_burst / kms_quota_qps) * 100.0, 1),
            "throttled_deadlock": v1_burst > kms_quota_qps,
        },
        "kms_v2": {
            "seed_deks_unwrapped": v2_deks,
            "steady_qps": round(v2_steady, 2),
            "reduction_vs_uncached_x": round(secrets_count / v2_steady, 1),
            "cold_burst_qps": round(v2_burst, 1),
            "quota_pct_2dp": round((v2_burst / kms_quota_qps) * 100.0, 2),
            "quota_pct_1dp": round((v2_burst / kms_quota_qps) * 100.0, 1),
            "throttled_deadlock": v2_burst > kms_quota_qps,
        },
        "peak_qps_reduction_v2_vs_v1_x": round(v1_burst / v2_burst, 1),
    }


def model2_bound_sa_token_renewal_and_exposure(
    pods: int = 24_000,
    business_qps: float = 80_000.0,
    ttl_s: float = 3_600.0,
    renew_frac: float = 0.8,
    burst_window_s: float = 60.0,
    apiservers: int = 3,
    jwks_ttl_s: float = 600.0,
    ecdsa_sign_per_core: float = 10_000.0,
    rsa2048_sign_per_core: float = 1_300.0,
) -> dict[str, float | int]:
    """复算 24,000 Pod 启用 Bound SA 令牌（3,600 s / 80% 续期）后的稳态签发、冷重连突发与平均暴露窗。"""
    renew_every_s = ttl_s * renew_frac
    steady_sign_s = pods / renew_every_s
    boot_burst_s = pods / burst_window_s
    mean_exposure_s = ttl_s / 2.0
    idp_qps = (pods / ttl_s) + (apiservers / jwks_ttl_s)
    reduction_vs_introspection = business_qps / idp_qps
    return {
        "pods": pods,
        "renew_every_s": round(renew_every_s, 1),
        "steady_sign_per_s": round(steady_sign_s, 2),
        "boot_burst_sign_per_s": round(boot_burst_s, 1),
        "mean_exposure_s": round(mean_exposure_s, 1),
        "idp_qps": round(idp_qps, 2),
        "reduction_vs_introspection_x": round(reduction_vs_introspection, 1),
        "burst_pct_of_1core_ecdsa": round((boot_burst_s / ecdsa_sign_per_core) * 100.0, 1),
        "burst_pct_of_1core_rsa2048": round((boot_burst_s / rsa2048_sign_per_core) * 100.0, 1),
    }


def model3_apiserver_boolean_access_chain() -> dict[str, object]:
    """验证 API Server 四阶段访问控制布尔方程、system:masters 短路旁路，以及 Node 鉴权可达图。"""
    def evaluate_chain(
        authn_results: list[bool],
        groups: set[str],
        authz_results: list[bool],
        admission_results: list[bool],
    ) -> dict[str, bool]:
        authn_ok = any(authn_results)
        super_bypass = "system:masters" in groups
        authz_ok = True if super_bypass else any(authz_results)
        admission_ok = all(admission_results)
        allowed = authn_ok and authz_ok and admission_ok
        return {
            "authn_ok": authn_ok,
            "super_group_bypass": super_bypass,
            "authz_ok": authz_ok,
            "admission_ok": admission_ok,
            "allowed": allowed,
        }

    # 1. 泄露的 system:masters 证书：即使 RBAC 全删（authz=[False]），依然在鉴权阶段短路放行
    masters_case = evaluate_chain([True], {"system:masters"}, [False, False], [True, True])
    # 2. 合法 OIDC 管理员提交特权 Pod：认证与 RBAC 通过，但在 PSA Restricted 准入阶段被 AND 串联否决
    psa_blocked_case = evaluate_chain([True], {"oidc:sre-prod"}, [False, True], [True, False])

    # 3. Node 鉴权器内存有向引用图：Node -> Pod -> Secret
    node_pods = {
        "worker-07": {"pod-a"},
        "worker-08": {"pod-b"},
    }
    pod_secrets = {
        "pod-a": {"payments/secret-a"},
        "pod-b": {"core/secret-root-db"},
    }

    def node_can_read_secret(node: str, secret: str) -> bool:
        return any(secret in pod_secrets.get(p, set()) for p in node_pods.get(node, set()))

    return {
        "system_masters_bypasses_empty_rbac": masters_case["allowed"] and masters_case["super_group_bypass"],
        "psa_restricted_blocks_privileged_admin_pod": not psa_blocked_case["allowed"],
        "worker07_read_local_pod_secret_allowed": node_can_read_secret("worker-07", "payments/secret-a"),
        "worker07_read_cross_node_secret_allowed": node_can_read_secret("worker-07", "core/secret-root-db"),
    }


def model4_imdsv2_hop_limit_ttl_drop() -> list[dict[str, int | str | bool]]:
    """验证 IMDSv2 会话令牌头校验与 HttpPutResponseHopLimit=1 在宿主机直连 vs 容器 veth 转发下的 TTL 归零拦截。"""
    cases = [
        ("宿主机原生进程（IMDSv2, Hop Limit=1, 0 跳路由）", True, 1, 0),
        ("容器内简单 GET SSRF（缺会话令牌，Hop Limit=1）", False, 1, 1),
        ("容器内 RCE 发 PUT（Hop Limit=1，经宿主机转发 1 跳）", True, 1, 1),
        ("放宽配置反模式：容器内 RCE 发 PUT（Hop Limit=2，1 跳）", True, 2, 1),
    ]
    rows: list[dict[str, int | str | bool]] = []
    for label, has_put_session, hop_limit, routing_hops in cases:
        ttl_at_receiver = hop_limit - routing_hops
        packet_delivered = ttl_at_receiver > 0
        cred_obtained = has_put_session and packet_delivered
        rows.append(
            {
                "scenario": label,
                "hop_limit": hop_limit,
                "routing_hops": routing_hops,
                "ttl_at_receiver": ttl_at_receiver,
                "token_packet_delivered": packet_delivered,
                "iam_cred_obtained": cred_obtained,
            }
        )
    return rows


def run_all() -> dict[str, object]:
    return {
        "model1_kms_v1_vs_v2_cold_start_storm": model1_kms_v1_vs_v2_cold_start_storm(),
        "model2_bound_sa_token_renewal_and_exposure": model2_bound_sa_token_renewal_and_exposure(),
        "model3_apiserver_boolean_access_chain": model3_apiserver_boolean_access_chain(),
        "model4_imdsv2_hop_limit_ttl_drop": model4_imdsv2_hop_limit_ttl_drop(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_kms_v1_vs_v2_cold_start_storm"]
    assert m1["kms_v1"]["steady_qps"] == 120.0 and m1["kms_v1"]["cold_burst_qps"] == 3600.0
    assert m1["kms_v1"]["quota_pct"] == 240.0 and m1["kms_v1"]["throttled_deadlock"] is True
    assert m1["kms_v2"]["steady_qps"] == 0.01 and m1["kms_v2"]["cold_burst_qps"] == 1.0
    assert m1["kms_v2"]["quota_pct_2dp"] == 0.07 and m1["kms_v2"]["throttled_deadlock"] is False
    assert m1["peak_qps_reduction_v2_vs_v1_x"] == 3600.0

    m2 = res["model2_bound_sa_token_renewal_and_exposure"]
    assert m2["renew_every_s"] == 2880.0 and m2["steady_sign_per_s"] == 8.33
    assert m2["boot_burst_sign_per_s"] == 400.0 and m2["mean_exposure_s"] == 1800.0
    assert m2["idp_qps"] == 6.67 and m2["reduction_vs_introspection_x"] == 11991.0
    assert m2["burst_pct_of_1core_ecdsa"] < 5.0

    m3 = res["model3_apiserver_boolean_access_chain"]
    assert m3["system_masters_bypasses_empty_rbac"] is True
    assert m3["psa_restricted_blocks_privileged_admin_pod"] is True
    assert m3["worker07_read_local_pod_secret_allowed"] is True
    assert m3["worker07_read_cross_node_secret_allowed"] is False

    m4 = res["model4_imdsv2_hop_limit_ttl_drop"]
    assert m4[0]["iam_cred_obtained"] is True
    assert m4[1]["iam_cred_obtained"] is False
    assert m4[2]["ttl_at_receiver"] == 0 and m4[2]["iam_cred_obtained"] is False
    assert m4[3]["ttl_at_receiver"] == 1 and m4[3]["iam_cred_obtained"] is True

    print("SELFTEST PASS: all 4 SEC-14 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-14 calculation models")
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
