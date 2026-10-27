"""
analysis/hospital.py
---------------------
Hospital-specific cybersecurity attack-path analysis, choke-point identification,
probability weighting (-log(p)), and non-destructive patch simulation.
"""

import math
import logging
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)

# EHR Database (A004), Radiology Server (A005), Pharmacy System (A006)
CRITICAL_HOSPITAL_ASSETS = ["A004", "A005", "A006"]


def get_hospital_attack_paths(max_hops: int = 6, exclude_cve: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Discovers attack paths from internet-exposed entry points to critical hospital assets.
    Weights paths using negative log probability: weight = -log(p_exploit).
    """
    if not isinstance(max_hops, int) or max_hops < 1 or max_hops > 15:
        raise ValueError(f"max_hops must be an integer between 1 and 15. Got: {max_hops}")

    from graph.connection import get_connection

    conn = get_connection()

    # Retrieve all simple paths from internet-exposed assets to critical hospital assets
    query = """
    MATCH (start:Asset {exposed_to_internet: true})
    MATCH (end:Asset)
    WHERE (end.criticality = 'critical' OR end.asset_id IN $critical_ids)
      AND start.asset_id <> end.asset_id
    MATCH p = (start)-[:CONNECTS_TO*..%d]->(end)
    WITH p, nodes(p) AS path_nodes
    RETURN [n IN path_nodes | n.asset_id] AS path_assets,
           [n IN path_nodes | n.hostname] AS path_hostnames,
           [n IN path_nodes | n.department] AS path_departments,
           length(p) AS hops
    """ % max_hops

    rows = conn.run_query(query, {"critical_ids": CRITICAL_HOSPITAL_ASSETS})

    # Retrieve all vulnerabilities and their probabilities for path weighting
    vuln_query = """
    MATCH (a:Asset)-[:HAS_VULNERABILITY]->(v:Vulnerability)
    RETURN a.asset_id AS asset_id, v.vuln_id AS vuln_id, v.cve_id AS cve_id,
           v.description AS description, v.cvss_score AS cvss_score,
           v.epss_score AS epss_score, v.in_kev AS in_kev,
           v.p_exploit AS p_exploit, v.p_source AS p_source
    """
    vuln_rows = conn.run_query(vuln_query)

    # Group vulnerabilities by asset, filtering out excluded CVE if simulating a patch
    asset_vulns: Dict[str, List[Dict[str, Any]]] = {}
    for vr in vuln_rows:
        if exclude_cve and vr.get("cve_id") == exclude_cve:
            continue
        asset_vulns.setdefault(vr["asset_id"], []).append(vr)

    evaluated_paths = []
    seen_key = set()

    for r in rows:
        assets = r["path_assets"]
        hostnames = r["path_hostnames"]
        key = "->".join(assets)
        if key in seen_key:
            continue
        seen_key.add(key)

        path_vulns = []
        path_p_list = []

        for asset_id in assets:
            v_list = asset_vulns.get(asset_id, [])
            if v_list:
                # Use maximum exploitability probability among vulnerabilities on the node
                max_p_vuln = max(
                    v_list,
                    key=lambda x: x.get("p_exploit") if x.get("p_exploit") is not None else (x.get("cvss_score", 0.0) / 10.0) ** 2
                )
                p_val = max_p_vuln.get("p_exploit")
                if p_val is None:
                    p_val = max(1e-4, min(0.999, ((max_p_vuln.get("cvss_score", 0.0) or 0.0) / 10.0) ** 2))
                p_val = max(1e-4, min(0.999, float(p_val)))

                for v in v_list:
                    path_vulns.append({
                        "asset_id": asset_id,
                        "cve_id": v.get("cve_id"),
                        "cvss_score": v.get("cvss_score"),
                        "epss_score": v.get("epss_score"),
                        "in_kev": v.get("in_kev"),
                        "p_exploit": v.get("p_exploit"),
                        "p_source": v.get("p_source"),
                    })
            else:
                # Node with no active vulns has low base compromise probability
                p_val = 0.1

            path_p_list.append(p_val)

        # Weight calculation: sum(-log(p))
        path_weight = sum(-math.log(p) for p in path_p_list)
        # Overall path probability: exp(-weight) = product(p)
        overall_prob = math.exp(-path_weight)

        evaluated_paths.append({
            "path_assets": assets,
            "path_hostnames": hostnames,
            "entry_asset": assets[0],
            "target_asset": assets[-1],
            "entry_hostname": hostnames[0],
            "target_hostname": hostnames[-1],
            "hops": r["hops"],
            "path_weight": round(path_weight, 4),
            "path_probability": round(overall_prob, 6),
            "vulnerabilities": path_vulns,
            "probability_interpretation": (
                f"Path weight is -log(P(exploit)) cumulative cost ({round(path_weight, 4)}). "
                f"Computed joint exploitation probability is {round(overall_prob * 100, 4)}%."
            ),
        })

    # Sort paths by risk: highest probability / lowest weight first
    evaluated_paths.sort(key=lambda p: (p["path_weight"], -p["path_probability"]))
    return evaluated_paths


def get_hospital_choke_points(top_n: int = 10, max_hops: int = 6) -> Dict[str, Any]:
    """
    Identifies hospital assets and vulnerabilities that appear across multiple attack paths
    from entry points to critical hospital systems (EHR, Radiology, Pharmacy).
    """
    paths = get_hospital_attack_paths(max_hops=max_hops)
    total_paths = len(paths)

    if total_paths == 0:
        return {
            "total_attack_paths": 0,
            "asset_choke_points": [],
            "cve_choke_points": [],
        }

    asset_counts: Dict[str, int] = {}
    asset_hostnames: Dict[str, str] = {}
    cve_counts: Dict[str, int] = {}
    cve_details: Dict[str, Dict[str, Any]] = {}

    for path in paths:
        path_assets = set(path["path_assets"])
        for aid, hname in zip(path["path_assets"], path["path_hostnames"]):
            asset_counts[aid] = asset_counts.get(aid, 0) + 1
            asset_hostnames[aid] = hname

        seen_cves = set()
        for v in path["vulnerabilities"]:
            cve = v.get("cve_id")
            if cve and cve not in seen_cves:
                seen_cves.add(cve)
                cve_counts[cve] = cve_counts.get(cve, 0) + 1
                if cve not in cve_details:
                    cve_details[cve] = v

    # Fetch asset metadata
    from graph.connection import get_connection

    conn = get_connection()
    all_assets = conn.run_query(
        "MATCH (a:Asset) RETURN a.asset_id AS asset_id, a.hostname AS hostname, "
        "a.asset_type AS asset_type, a.criticality AS criticality, a.department AS department"
    )
    asset_meta = {a["asset_id"]: a for a in all_assets}

    ranked_assets = []
    for aid, count in sorted(asset_counts.items(), key=lambda x: x[1], reverse=True):
        meta = asset_meta.get(aid, {})
        pct = round((count / total_paths) * 100, 2)
        ranked_assets.append({
            "asset_id": aid,
            "hostname": meta.get("hostname", asset_hostnames.get(aid, aid)),
            "asset_type": meta.get("asset_type"),
            "criticality": meta.get("criticality"),
            "department": meta.get("department"),
            "path_count": count,
            "total_paths": total_paths,
            "percentage_of_paths": pct,
        })

    ranked_cves = []
    for cve, count in sorted(cve_counts.items(), key=lambda x: x[1], reverse=True):
        detail = cve_details.get(cve, {})
        pct = round((count / total_paths) * 100, 2)
        ranked_cves.append({
            "cve_id": cve,
            "cvss_score": detail.get("cvss_score"),
            "epss_score": detail.get("epss_score"),
            "in_kev": detail.get("in_kev"),
            "p_exploit": detail.get("p_exploit"),
            "path_count": count,
            "total_paths": total_paths,
            "percentage_of_paths": pct,
        })

    return {
        "total_attack_paths": total_paths,
        "asset_choke_points": ranked_assets[:top_n],
        "cve_choke_points": ranked_cves[:top_n],
    }


def simulate_patch_analysis(cve_id: str, max_hops: int = 6) -> Dict[str, Any]:
    """
    Simulates patching a vulnerability (cve_id) non-destructively:
    1. Obtains all attack paths using get_hospital_attack_paths().
    2. Splits paths into paths_using_cve and paths_not_using_cve.
    3. Calculates before_max probability (across all paths) and after_max probability (across paths_not_using_cve).
    4. Computes impact metrics: paths_eliminated, paths_remaining, risk_reduction_pct, paths_blocked_pct.
    5. Leaves Neo4j graph completely unaltered.
    """
    all_paths = get_hospital_attack_paths(max_hops=max_hops)
    total_paths = len(all_paths)

    paths_using_cve = []
    paths_not_using_cve = []

    for path in all_paths:
        vulns_on_path = path.get("vulnerabilities", [])
        cve_ids_on_path = {v.get("cve_id") for v in vulns_on_path if v.get("cve_id")}
        if cve_id in cve_ids_on_path:
            paths_using_cve.append(path)
        else:
            paths_not_using_cve.append(path)

    paths_eliminated = len(paths_using_cve)
    paths_remaining = len(paths_not_using_cve)

    before_max = max((p["path_probability"] for p in all_paths), default=0.0)
    after_max = max((p["path_probability"] for p in paths_not_using_cve), default=0.0)

    if before_max > 0:
        risk_reduction_pct = round(((before_max - after_max) / before_max) * 100.0, 2)
    else:
        risk_reduction_pct = 0.0

    if total_paths > 0:
        paths_blocked_pct = round((paths_eliminated / total_paths) * 100.0, 2)
    else:
        paths_blocked_pct = 0.0

    impact_analysis = {
        "paths_eliminated": paths_eliminated,
        "paths_remaining": paths_remaining,
        "risk_reduction_pct": risk_reduction_pct,
        "paths_blocked_pct": paths_blocked_pct,
        "paths_eliminated_count": paths_eliminated,
        "max_risk_reduction_percentage": risk_reduction_pct,
        "removed_paths": [
            {
                "path_assets": p["path_assets"],
                "path_hostnames": p["path_hostnames"],
                "entry_hostname": p["entry_hostname"],
                "target_hostname": p["target_hostname"],
                "baseline_probability": p["path_probability"],
            }
            for p in paths_using_cve
        ],
    }

    return {
        "cve_id": cve_id,
        "baseline_summary": {
            "total_paths": total_paths,
            "max_path_probability": round(before_max, 6),
        },
        "patched_summary": {
            "total_paths": paths_remaining,
            "max_path_probability": round(after_max, 6),
        },
        "impact_analysis": impact_analysis,
        "graph_state_status": "restored / unaltered (simulation performed in-memory)",
    }


simulate_patch = simulate_patch_analysis

