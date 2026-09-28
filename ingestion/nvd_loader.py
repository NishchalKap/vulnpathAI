"""
ingestion/nvd_loader.py
--------------------------
Loads the Kaggle NVD Cybersecurity Dataset into Neo4j in batches of 1000
as (:Vulnerability:CVECatalog) nodes and links matching (:Vulnerability)
nodes via MERGED_WITH relationships.
"""

import argparse
import logging
from pathlib import Path
from typing import Dict, Optional, List

import pandas as pd

from graph.connection import get_connection

logger = logging.getLogger(__name__)
DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# Canonical field -> list of possible source column names
COLUMN_ALIASES: Dict[str, List[str]] = {
    "cve_id": ["cve_id", "cve id", "cveid", "cve", "id"],
    "description": ["description", "desc", "summary", "cve_description"],
    "cvss_score": [
        "cvss_score", "cvss_base_score", "base score", "cvss score", "cvss_v3_basescore",
        "basescore", "base_score", "cvssv3_basescore", "cvss3_score", "score",
    ],
    "published_date": ["published_date", "published date", "publisheddate", "pub_date", "published"],
    "cwe": ["cwe", "cwe_id", "cwe_code"],
}


def _build_rename_map(columns: List[str]) -> Dict[str, str]:
    normalized = {c: c.strip().lower().replace(" ", "_") for c in columns}
    rename_map = {}
    for canonical, aliases in COLUMN_ALIASES.items():
        alias_set = {a.lower().replace(" ", "_") for a in aliases}
        for orig_col, norm_col in normalized.items():
            if norm_col in alias_set:
                rename_map[orig_col] = canonical
                break
    return rename_map


MERGE_CVE_CATALOG = """
UNWIND $rows AS row
MERGE (cat:Vulnerability:CVECatalog {cve_id: row.cve_id})
SET cat.cvss_score = toFloat(row.cvss_score),
    cat.description = row.description,
    cat.published_date = row.published_date,
    cat.cwe = row.cwe
WITH cat, row
OPTIONAL MATCH (v:Vulnerability {cve_id: row.cve_id})
WHERE NOT v:CVECatalog
FOREACH (_ IN CASE WHEN v IS NOT NULL THEN [1] ELSE [] END |
    MERGE (v)-[:MERGED_WITH]->(cat)
)
"""


def _clean_chunk(df: pd.DataFrame, rename_map: Dict[str, str]) -> List[dict]:
    # Derive CWE from vulnerability flags if cwe is absent in raw data
    if "cwe" not in rename_map.values() and "cwe" not in df.columns:
        cwe_list = []
        for _, row in df.iterrows():
            cwes = []
            if row.get("Flag_Buffer_Overflow") == 1: cwes.append("CWE-120 (Buffer Overflow)")
            elif row.get("Flag_RCE") == 1: cwes.append("CWE-94 (Remote Code Execution)")
            elif row.get("Flag_XSS") == 1: cwes.append("CWE-79 (Cross-site Scripting)")
            elif row.get("Flag_SQLi") == 1: cwes.append("CWE-89 (SQL Injection)")
            elif row.get("Flag_Privilege_Escalation") == 1: cwes.append("CWE-269 (Privilege Escalation)")
            elif row.get("Flag_DoS") == 1: cwes.append("CWE-400 (Denial of Service)")
            elif row.get("Flag_Directory_Traversal") == 1: cwes.append("CWE-22 (Directory Traversal)")
            cwe_list.append(cwes[0] if cwes else "NVD-Uncategorized")
        df["cwe"] = cwe_list

    df = df.rename(columns=rename_map)
    keep_cols = [c for c in COLUMN_ALIASES.keys() if c in df.columns]
    if "cve_id" not in keep_cols:
        raise ValueError(
            f"Could not find a CVE ID column. Columns available: {list(df.columns)}"
        )
    df = df[keep_cols].copy()
    df = df.dropna(subset=["cve_id"])

    if "cvss_score" in df.columns:
        df["cvss_score"] = pd.to_numeric(df["cvss_score"], errors="coerce")

    # Ensure all missing keys exist
    for col in COLUMN_ALIASES.keys():
        if col not in df.columns:
            df[col] = None

    df = df.where(pd.notnull(df), None)
    return df.to_dict(orient="records")


def load_nvd_catalog(
    path: Path,
    batch_size: int = 1000,
    limit_rows: Optional[int] = None,
) -> int:
    """Streams the NVD CSV into Neo4j in batches of 1000."""
    conn = get_connection()
    total_written = 0

    header = pd.read_csv(path, nrows=0)
    rename_map = _build_rename_map(list(header.columns))
    logger.info("Detected column mapping: %s", rename_map)

    reader = pd.read_csv(path, chunksize=batch_size)
    for chunk in reader:
        rows = _clean_chunk(chunk, rename_map)
        if not rows:
            continue
        
        if limit_rows and (total_written + len(rows)) > limit_rows:
            rows = rows[:(limit_rows - total_written)]

        conn.run_batch_write(MERGE_CVE_CATALOG, rows, batch_size=len(rows))
        total_written += len(rows)
        print(f"Ingested {total_written} rows so far...")
        logger.info("Ingested %d rows so far...", total_written)

        if limit_rows and total_written >= limit_rows:
            logger.info("Reached limit_rows=%d, stopping.", limit_rows)
            break

    logger.info("NVD catalog ingestion complete: %d CVE records written.", total_written)
    return total_written


def create_index() -> None:
    conn = get_connection()
    conn.run_write(
        "CREATE INDEX cve_catalog_cve_id_idx IF NOT EXISTS "
        "FOR (v:CVECatalog) ON (v.cve_id)"
    )
    conn.run_write(
        "CREATE INDEX cve_catalog_cvss_idx IF NOT EXISTS "
        "FOR (v:CVECatalog) ON (v.cvss_score)"
    )


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(description="Load the NVD CVE dataset into Neo4j.")
    parser.add_argument("--path", type=str, required=True, help="Path to NVD dataset CSV")
    parser.add_argument("--limit", type=int, default=None, help="Optional row cap for testing")
    parser.add_argument("--batch-size", type=int, default=1000, help="Batch size (default 1000)")
    args = parser.parse_args()

    csv_path = Path(args.path)
    if not csv_path.exists():
        raise SystemExit(f"File not found: {csv_path}")

    create_index()
    n = load_nvd_catalog(csv_path, batch_size=args.batch_size, limit_rows=args.limit)
    print(f"Loaded {n} CVE records into Neo4j.")
