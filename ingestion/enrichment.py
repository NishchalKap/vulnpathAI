"""
ingestion/enrichment.py
-----------------------
Integrates EPSS (FIRST) and CISA KEV enrichment into the vulnerability ingestion workflow.

EPSS score: probability of exploitation in next 30 days [0, 1].
KEV: CISA Known Exploited Vulnerabilities catalog (fact of exploitation).
Fallback: CVSS-derived probability = (cvss / 10.0)^2 clamped to [1e-4, 0.999].
"""

import json
import logging
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Any, Set, Optional

logger = logging.getLogger(__name__)

EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
EPSS_CACHE_PATH = DATA_DIR / ".epss_cache.json"
KEV_CACHE_PATH = DATA_DIR / ".kev_cache.json"

KEV_FLOOR = 0.9
P_MIN = 1e-4
P_MAX = 0.999


def _read_json(path: Path) -> Optional[Any]:
    if path.exists():
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            logger.warning("Failed to read cache %s: %s", path, e)
    return None


def _write_json(path: Path, obj: Any) -> None:
    try:
        os.makedirs(path.parent, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2)
    except Exception as e:
        logger.warning("Failed to write cache %s: %s", path, e)


def fetch_epss(cve_ids: List[str], offline: bool = False) -> Dict[str, float]:
    """Fetch EPSS scores for a list of CVE IDs using batching and caching."""
    cache = _read_json(EPSS_CACHE_PATH) or {}
    wanted = [c for c in dict.fromkeys(cve_ids) if c and c not in cache]

    if wanted and not offline:
        for i in range(0, len(wanted), 100):
            batch = wanted[i:i + 100]
            url = f"{EPSS_URL}?cve={','.join(batch)}"
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "vulnpath-ai-hospital"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    payload = json.load(resp)
                for row in payload.get("data", []):
                    cache[row["cve"]] = float(row["epss"])
                for cve in batch:
                    cache.setdefault(cve, None)
            except Exception as e:
                logger.warning("EPSS API request failed for batch: %s. Using fallbacks.", e)
                break
        _write_json(EPSS_CACHE_PATH, cache)

    return {k: v for k, v in cache.items() if v is not None}


def load_kev(offline: bool = False) -> Set[str]:
    """Fetch CISA KEV set of CVE IDs with caching."""
    cache = _read_json(KEV_CACHE_PATH)
    if cache is not None:
        return set(cache)

    if offline:
        return set()

    try:
        req = urllib.request.Request(KEV_URL, headers={"User-Agent": "vulnpath-ai-hospital"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.load(resp)
        kev = sorted({v["cveID"] for v in payload.get("vulnerabilities", [])})
        _write_json(KEV_CACHE_PATH, kev)
        return set(kev)
    except Exception as e:
        logger.warning("CISA KEV API request failed: %s", e)
        return set()


def cvss_fallback_probability(cvss: float) -> float:
    """Calculates quadratic fallback exploitability probability based on CVSS score."""
    score = float(cvss) if cvss is not None else 0.0
    return max(P_MIN, min(P_MAX, (score / 10.0) ** 2))


def enrich_vulnerability_list(vulns: List[Dict[str, Any]], offline: bool = False) -> List[Dict[str, Any]]:
    """Enriches vulnerability dicts with epss_score, in_kev, p_exploit, and p_source."""
    cve_ids = [v.get("cve_id") for v in vulns if v.get("cve_id")]
    epss_map = fetch_epss(cve_ids, offline=offline)
    kev_set = load_kev(offline=offline)

    enriched = []
    for v in vulns:
        cve_id = v.get("cve_id")
        cvss = v.get("cvss_score")
        if cvss is None:
            cvss = v.get("cvss", 0.0)

        epss_score = epss_map.get(cve_id) if cve_id else None
        in_kev = bool(cve_id and cve_id in kev_set)

        if epss_score is not None:
            p = float(epss_score)
            source = "epss"
        else:
            p = cvss_fallback_probability(cvss)
            source = "cvss-estimate"

        if in_kev:
            p = max(p, KEV_FLOOR)
            source = "kev"

        p_clamped = max(P_MIN, min(P_MAX, p))

        item = dict(v)
        item["epss_score"] = epss_score
        item["in_kev"] = in_kev
        item["p_exploit"] = round(p_clamped, 6)
        item["p_source"] = source
        enriched.append(item)

    return enriched


def enrich_graph_vulnerabilities(offline: bool = False) -> int:
    """Enriches all vulnerabilities stored in Neo4j with EPSS, KEV, and p_exploit."""
    from graph.connection import get_connection
    from graph.nodes import update_vulnerability_enrichment

    conn = get_connection()
    vulns = conn.run_query(
        "MATCH (v:Vulnerability) RETURN v.vuln_id AS vuln_id, v.cve_id AS cve_id, v.cvss_score AS cvss_score"
    )
    if not vulns:
        logger.info("No vulnerabilities found in graph to enrich.")
        return 0

    enriched = enrich_vulnerability_list(vulns, offline=offline)
    update_vulnerability_enrichment(enriched)
    logger.info("Enriched %d vulnerabilities in graph.", len(enriched))
    return len(enriched)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    count = enrich_graph_vulnerabilities()
    print(f"Enriched {count} vulnerabilities.")
