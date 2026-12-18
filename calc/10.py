#!/usr/bin/env python3
"""SEC-10 calculation models: Linux Capability bitmasks & execve transitions, UserNS uid_map arithmetic, DAC mode12, and privilege reduction.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/10-linux-dac-capabilities.md.
"""
from __future__ import annotations

import argparse
import json
import sys


def model1_capability_bitmasks_and_execve_transition() -> dict[str, object]:
    """核验 Linux 6.x 41 项 Capability 掩码、容器默认 14 项掩码，以及 execve() 与 no_new_privs=1 钳制方程。"""
    cap_last = 40
    full_mask = (1 << (cap_last + 1)) - 1  # 0x000001ffffffffff
    docker_default_mask = 0x00000000A80425FB
    cap_dac_read_search = 1 << 2    # 0x4
    cap_net_bind_service = 1 << 10  # 0x400
    cap_net_raw = 1 << 13           # 0x2000
    cap_sys_admin = 1 << 21         # 0x200000

    def execve_caps(
        p_perm: int,
        p_inh: int,
        p_bnd: int,
        p_amb: int,
        f_perm: int,
        f_inh: int,
        f_eff: int,
        no_new_privs: bool,
    ) -> dict[str, str]:
        has_file_caps = (f_perm | f_inh) != 0
        new_amb = 0 if has_file_caps else p_amb
        raw_perm = (p_inh & f_inh) | (f_perm & p_bnd)
        new_perm = ((raw_perm & p_perm) | new_amb) if no_new_privs else (raw_perm | new_amb)
        new_eff = new_perm if f_eff == 1 else new_amb
        return {
            "CapPrm": f"0x{new_perm:016x}",
            "CapEff": f"0x{new_eff:016x}",
            "CapAmb": f"0x{new_amb:016x}",
        }

    # 演示 drop: ["ALL"] 后执行带 cap_sys_admin+ep 文件的 NNP=0 vs NNP=1 结果
    nnp_off = execve_caps(0, 0, full_mask, 0, cap_sys_admin, 0, 1, no_new_privs=False)
    nnp_on = execve_caps(0, 0, full_mask, 0, cap_sys_admin, 0, 1, no_new_privs=True)
    # 演示仅靠 Ambient 跨 execve 传递 CAP_NET_BIND_SERVICE（普通无扩展属性二进制）
    amb_bind = execve_caps(
        cap_net_bind_service, cap_net_bind_service, cap_net_bind_service, cap_net_bind_service,
        0, 0, 0, no_new_privs=True,
    )

    return {
        "linux_6x_cap_count": bin(full_mask).count("1"),
        "linux_6x_full_mask": f"0x{full_mask:016x}",
        "docker_default_cap_count": bin(docker_default_mask).count("1"),
        "docker_default_mask": f"0x{docker_default_mask:016x}",
        "named_masks": {
            "CAP_DAC_READ_SEARCH": f"0x{cap_dac_read_search:x}",
            "CAP_NET_BIND_SERVICE": f"0x{cap_net_bind_service:x}",
            "CAP_NET_RAW": f"0x{cap_net_raw:x}",
            "CAP_SYS_ADMIN": f"0x{cap_sys_admin:x}",
        },
        "execve_file_cap_nnp_off": nnp_off,
        "execve_file_cap_nnp_on_clamped": nnp_on,
        "execve_ambient_net_bind_service": amb_bind,
    }


def model2_user_namespace_uid_map_arithmetic(
    ns_start: int = 0,
    host_start: int = 131_072,
    span: int = 65_536,
    pods_per_node: int = 250,
) -> dict[str, float | int | bool]:
    """核算 Kubernetes KEP-127 User Namespace 线性 UID 映射区间与单节点 250 Pod 空间占比。"""
    uid0_host = host_start + (0 - ns_start)
    uid_max_host = host_start + (span - 1 - ns_start)
    total_allocated = pods_per_node * span
    uid32_space = 1 << 32
    space_pct = (total_allocated / float(uid32_space)) * 100.0
    max_non_overlapping_pods = (uid32_space - span) // span
    return {
        "container_uid0_host_uid": uid0_host,
        "container_uid65535_host_uid": uid_max_host,
        "host_start_aligned_65536": host_start % 65_536 == 0,
        "pods_per_node": pods_per_node,
        "allocated_uids_per_node": total_allocated,
        "uid32_space_used_pct": round(space_pct, 2),
        "max_non_overlapping_pods_32bit": max_non_overlapping_pods,
    }


def model3_dac_mode12_bitfield_decoder() -> list[dict[str, int | str | bool]]:
    """解码 12-bit Inode 权限位（SUID 04000 / SGID 02000 / Sticky 01000 + u/g/o 0777）。"""
    samples = [
        ("/usr/bin/pkexec（高危 SUID 默认位）", 0o4755),
        ("/tmp（全局可写粘滞位目录）", 0o1777),
        ("加固后的普通可执行程序", 0o0755),
        ("隔离密钥文件（仅属主读写）", 0o0600),
    ]
    rows: list[dict[str, int | str | bool]] = []
    for label, mode in samples:
        rows.append(
            {
                "object": label,
                "octal_mode": f"{mode:04o}",
                "suid_04000": bool(mode & 0o4000),
                "sgid_02000": bool(mode & 0o2000),
                "sticky_01000": bool(mode & 0o1000),
                "base_rwx_octal": f"{mode & 0o777:03o}",
            }
        )
    return rows


def model4_privilege_reduction_ladder(
    sys_admin_checks: int = 451,
    total_cap_checks: int = 1_167,
) -> dict[str, object]:
    """核算 CAP_SYS_ADMIN 历史占比（451/1167）与五档容器权限收敛阶梯（41 -> 14 -> 3 -> 1 -> 0）。"""
    tiers = [
        ("特权容器（privileged: true）", 41),
        ("Docker / containerd 默认配置", 14),
        ("systemd 加固守护单元（<= 3 项）", 3),
        ("边缘网关（仅 CAP_NET_BIND_SERVICE）", 1),
        ("零特权微服务 Pod（drop ALL + 端口 >= 1024）", 0),
    ]
    rows = [
        {
            "tier": label,
            "effective_caps": count,
            "reduction_vs_full_pct": round((1.0 - count / 41.0) * 100.0, 1),
        }
        for label, count in tiers
    ]
    return {
        "cap_sys_admin_linux32_share_pct": round((sys_admin_checks / float(total_cap_checks)) * 100.0, 2),
        "reduction_ladder": rows,
    }


def run_all() -> dict[str, object]:
    return {
        "model1_capability_bitmasks_and_execve_transition": model1_capability_bitmasks_and_execve_transition(),
        "model2_user_namespace_uid_map_arithmetic": model2_user_namespace_uid_map_arithmetic(),
        "model3_dac_mode12_bitfield_decoder": model3_dac_mode12_bitfield_decoder(),
        "model4_privilege_reduction_ladder": model4_privilege_reduction_ladder(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_capability_bitmasks_and_execve_transition"]
    assert m1["linux_6x_cap_count"] == 41
    assert m1["linux_6x_full_mask"] == "0x000001ffffffffff"
    assert m1["docker_default_cap_count"] == 14
    assert m1["execve_file_cap_nnp_off"]["CapEff"] == "0x0000000000200000"
    assert m1["execve_file_cap_nnp_on_clamped"]["CapEff"] == "0x0000000000000000"
    assert m1["execve_ambient_net_bind_service"]["CapEff"] == "0x0000000000000400"

    m2 = res["model2_user_namespace_uid_map_arithmetic"]
    assert m2["container_uid0_host_uid"] == 131_072
    assert m2["container_uid65535_host_uid"] == 196_607
    assert m2["allocated_uids_per_node"] == 16_384_000
    assert m2["uid32_space_used_pct"] == 0.38

    m3 = res["model3_dac_mode12_bitfield_decoder"]
    assert m3[0]["suid_04000"] is True and m3[0]["octal_mode"] == "4755"
    assert m3[1]["sticky_01000"] is True and m3[1]["octal_mode"] == "1777"
    assert m3[3]["suid_04000"] is False and m3[3]["octal_mode"] == "0600"

    m4 = res["model4_privilege_reduction_ladder"]
    assert m4["cap_sys_admin_linux32_share_pct"] == 38.65
    assert m4["reduction_ladder"][4]["reduction_vs_full_pct"] == 100.0

    print("SELFTEST PASS: all 4 SEC-10 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-10 calculation models")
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
