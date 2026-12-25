"""Perceptual image deduplication using ImageHash (pHash + dHash) inside isolated venv.

Clusters exact copies, re-encodes, resizes, and light crops across Case or Geo-Photo images.
Zero external network requests.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

from .platform_utils import run_hidden_kwargs

_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]+\Z")


def _hamming_hex(h1: str, h2: str) -> int:
    if not isinstance(h1, str) or not isinstance(h2, str):
        return 64
    s1, s2 = h1.strip(), h2.strip()
    if not _HEX_HASH_RE.match(s1) or not _HEX_HASH_RE.match(s2):
        return 64
    return (int(s1, 16) ^ int(s2, 16)).bit_count()


def compute_hashes_batch(paths: list[Path], py_exe: str, *, timeout: float = 90.0) -> dict[str, dict[str, str]]:
    """Compute phash and dhash for multiple local images in a single subprocess call."""
    if not paths or not py_exe or not Path(py_exe).exists():
        return {}
    snippet = (
        "import json, sys\n"
        "from PIL import Image\n"
        "import imagehash\n"
        "paths = json.loads(sys.argv[1])\n"
        "out = {}\n"
        "for p in paths:\n"
        "    try:\n"
        "        img = Image.open(p)\n"
        "        out[p] = {'phash': str(imagehash.phash(img)), 'dhash': str(imagehash.dhash(img)), 'size': f'{img.width}x{img.height}'}\n"
        "    except Exception as exc:\n"
        "        out[p] = {'error': str(exc)[:120]}\n"
        "print('__IHASH__' + json.dumps(out))\n"
    )
    proc = subprocess.run(
        [py_exe, "-c", snippet, json.dumps([str(p) for p in paths])],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        **run_hidden_kwargs(),
    )
    marker = next((ln for ln in (proc.stdout or "").splitlines() if ln.startswith("__IHASH__")), "")
    if proc.returncode != 0 or not marker:
        detail = (proc.stderr or proc.stdout or "").strip()[-240:]
        raise RuntimeError(f"ImageHash failed (code {proc.returncode}): {detail}")
    raw = json.loads(marker[len("__IHASH__"):])
    return {k: v for k, v in raw.items() if isinstance(v, dict) and v.get("phash")}


def cluster_images_by_hash(entries: list[dict[str, Any]], *, threshold: int = 10) -> dict[str, Any]:
    """Cluster hashed image records using min(pHash, dHash) Hamming distance + Union-Find."""
    if isinstance(threshold, bool):
        raise ValueError("threshold must be an integer between 0 and 32.")
    thr = max(0, min(32, int(threshold)))
    valid = [e for e in entries if e.get("phash") and e.get("dhash")]
    n = len(valid)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    pair_dists: dict[tuple[int, int], int] = {}
    for i in range(n):
        for j in range(i + 1, n):
            dp = _hamming_hex(valid[i]["phash"], valid[j]["phash"])
            dd = _hamming_hex(valid[i]["dhash"], valid[j]["dhash"])
            dist = min(dp, dd)
            if dist <= thr:
                union(i, j)
                pair_dists[(i, j)] = dist

    groups: dict[int, list[int]] = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(i)

    clusters: list[dict[str, Any]] = []
    ungrouped = 0
    for idxs in groups.values():
        if len(idxs) < 2:
            ungrouped += 1
            continue
        min_d = 64
        max_d = 0
        for a_pos in range(len(idxs)):
            for b_pos in range(a_pos + 1, len(idxs)):
                ia, ib = idxs[a_pos], idxs[b_pos]
                d = min(
                    _hamming_hex(valid[ia]["phash"], valid[ib]["phash"]),
                    _hamming_hex(valid[ia]["dhash"], valid[ib]["dhash"]),
                )
                min_d = min(min_d, d)
                max_d = max(max_d, d)
        similarity = int(round((1.0 - min_d / 64.0) * 100))
        clusters.append({
            "kind": "exact" if min_d == 0 else "near_duplicate",
            "min_distance": min_d,
            "max_distance": max_d,
            "similarity_pct": max(0, min(100, similarity)),
            "items": [valid[i] for i in idxs],
        })

    clusters.sort(key=lambda c: (c["min_distance"], -len(c["items"])))
    return {
        "threshold": thr,
        "scanned_count": n,
        "duplicate_groups": len(clusters),
        "ungrouped_count": ungrouped,
        "clusters": clusters,
    }


def find_case_duplicates(
    case_id: str,
    *,
    geophoto: Any,
    installer: Any,
    threshold: int = 10,
    scope: str = "case",
) -> dict[str, Any]:
    """Scan images belonging to a case (or all Geo-Photo jobs) and cluster perceptual duplicates."""
    ih_st = installer.get_status("imagehash")
    installed = ih_st.get("status") == "installed" and bool(ih_st.get("python"))

    records: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    for j_meta in geophoto.list_jobs():
        if scope != "all_geo" and str(j_meta.get("case_id") or "") != str(case_id):
            continue
        job = geophoto.get_job(j_meta["id"])
        if not job:
            continue
        for it in job.get("items") or []:
            fp = geophoto.resolve_item_path(job["id"], it["id"])
            if not fp or not fp.is_file():
                continue
            key = str(fp.resolve())
            if key in seen_paths:
                continue
            seen_paths.add(key)
            records.append({
                "job_id": job["id"],
                "item_id": it["id"],
                "filename": it.get("filename") or fp.name,
                "image_url": it.get("image_url") or f"/api/geophoto/image/{job['id']}/{it['id']}",
                "case_id": job.get("case_id") or "",
                "path": fp,
            })

    if not installed:
        return {
            "imagehash_installed": False,
            "threshold": threshold,
            "scope": scope,
            "scanned_count": len(records),
            "duplicate_groups": 0,
            "ungrouped_count": len(records),
            "clusters": [],
            "install_hint": "Install ImageHash from Tools → ImageHash to detect duplicate and cropped photos.",
        }

    if not records:
        return {
            "imagehash_installed": True,
            "threshold": threshold,
            "scope": scope,
            "scanned_count": 0,
            "duplicate_groups": 0,
            "ungrouped_count": 0,
            "clusters": [],
        }

    hashes = compute_hashes_batch([r["path"] for r in records], ih_st["python"])
    enriched: list[dict[str, Any]] = []
    for r in records:
        hinfo = hashes.get(str(r["path"]))
        if not hinfo:
            continue
        enriched.append({
            "job_id": r["job_id"],
            "item_id": r["item_id"],
            "filename": r["filename"],
            "image_url": r["image_url"],
            "case_id": r["case_id"],
            "phash": hinfo["phash"],
            "dhash": hinfo["dhash"],
            "size": hinfo.get("size", ""),
        })

    result = cluster_images_by_hash(enriched, threshold=threshold)
    result["imagehash_installed"] = True
    result["scope"] = scope
    return result
