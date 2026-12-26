#!/usr/bin/env python3
"""SupplyGuard AI RAG evidence pipeline.

Reads per-PR feature/findings CSVs, optionally adds historical security-intelligence
metadata, queries OSV for exact npm package versions, and writes a JSONL evidence
corpus plus per-update RAG contexts. Does not install packages or execute package code.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

OSV_QUERY_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{}"
USER_AGENT = "SupplyGuardAI-RAG/1.0"

STOPWORDS = {
    "the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "with",
    "from", "by", "is", "are", "was", "were", "be", "this", "that", "new",
    "old", "version", "package", "change", "changes", "file", "line", "lines",
}


def eprint(*args: Any) -> None:
    print(*args, file=sys.stderr)


def clean_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def split_tokens(text: str) -> set[str]:
    tokens = re.findall(r"[a-zA-Z][a-zA-Z0-9_./-]{1,}", text.lower())
    return {token for token in tokens if token not in STOPWORDS and len(token) > 2}


def request_json(
    url: str,
    payload: dict[str, Any] | None = None,
    retries: int = 3,
) -> dict[str, Any]:
    body = None
    method = "GET"
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        method = "POST"
        headers["Content-Type"] = "application/json"

    last_error: Exception | None = None
    for attempt in range(retries):
        try:
            req = Request(url, data=body, headers=headers, method=method)
            with urlopen(req, timeout=30) as resp:
                result = json.loads(resp.read().decode("utf-8"))
                if not isinstance(result, dict):
                    raise ValueError(f"Expected a JSON object from {url}")
                return result
        except (HTTPError, URLError, TimeoutError, json.JSONDecodeError, ValueError) as exc:
            last_error = exc
            if attempt + 1 < retries:
                time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"HTTP request failed: {url}\n{last_error}")


def stable_id(*parts: str) -> str:
    data = "\x1f".join(parts).encode("utf-8", errors="replace")
    return hashlib.sha256(data).hexdigest()[:16]


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def build_local_intel_docs(rows: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Only ingest successful rows containing actual security-intelligence fields."""
    docs: list[dict[str, Any]] = []
    for row in rows:
        if clean_text(row.get("status")).strip().lower() != "ok":
            continue

        attack_id = clean_text(row.get("attack_id")).strip()
        attack_title = clean_text(row.get("attack_title")).strip()
        references = clean_text(row.get("references")).strip()
        source = clean_text(row.get("source") or row.get("artifact_source")).strip()

        # Dataset provenance alone (e.g. OMCBench) is not security evidence.
        if not any((attack_id, attack_title, references)):
            continue

        package = clean_text(row.get("package")).strip()
        old_version = clean_text(row.get("old_version")).strip()
        new_version = clean_text(row.get("new_version")).strip()
        if not package:
            continue

        text_parts = [
            package, f"update {old_version} to {new_version}",
            attack_id, attack_title, references, source,
        ]
        docs.append({
            "doc_id": stable_id(
                "local", package, old_version, new_version,
                attack_id, attack_title, references,
            ),
            "doc_type": "local_security_intelligence",
            "source": source or "local",
            "title": attack_title or attack_id or f"Security intelligence for {package}",
            "evidence_kind": "known_malicious_package" if attack_id else "security_incident",
            "package": package,
            "version": new_version,
            "old_version": old_version,
            "attack_id": attack_id,
            "references": references,
            "text": "\n".join(part for part in text_parts if part),
        })
    return docs


def query_osv_versions(
    updates: list[tuple[str, str]],
    cache_dir: Path,
    skip_osv: bool,
    batch_size: int = 100,
) -> dict[tuple[str, str], list[dict[str, Any]]]:
    results: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    if skip_osv:
        return results

    cache_dir.mkdir(parents=True, exist_ok=True)
    unique = sorted(set(updates))
    batch_size = max(1, min(batch_size, 100))
    batches = [unique[i:i + batch_size] for i in range(0, len(unique), batch_size)]

    for batch_index, batch in enumerate(batches, 1):
        cache_key = stable_id("querybatch", *[f"{package}@{version}" for package, version in batch])
        cache_path = cache_dir / f"querybatch_{cache_key}.json"
        payload: Any = None

        if cache_path.exists():
            try:
                payload = json.loads(cache_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                eprint(f"[WARN] Ignoring invalid OSV cache {cache_path}: {exc}")

        if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
            request = {
                "queries": [
                    {"package": {"name": package, "ecosystem": "npm"}, "version": version}
                    for package, version in batch
                ]
            }
            print(f"  OSV query batch {batch_index}/{len(batches)} ({len(batch)} versions)")
            payload = request_json(OSV_QUERY_BATCH_URL, request)
            cache_path.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
            )

        for (package, version), item in zip(batch, payload.get("results", [])):
            if not isinstance(item, dict):
                continue
            for vuln in item.get("vulns", []) or []:
                if isinstance(vuln, dict):
                    results[(package, version)].append(vuln)
    return results


def expand_osv_details(
    osv_hits: dict[tuple[str, str], list[dict[str, Any]]],
    cache_dir: Path,
    skip_osv: bool,
) -> list[dict[str, Any]]:
    docs: list[dict[str, Any]] = []
    seen: set[str] = set()
    detail_dir = cache_dir / "details"
    if not skip_osv:
        detail_dir.mkdir(parents=True, exist_ok=True)

    for (package, version), hits in sorted(osv_hits.items()):
        for hit in hits:
            vuln_id = clean_text(hit.get("id")).strip()
            if not vuln_id:
                continue
            cache_path = detail_dir / f"{re.sub(r'[^A-Za-z0-9_.-]', '_', vuln_id)}.json"
            try:
                if cache_path.exists():
                    detail = json.loads(cache_path.read_text(encoding="utf-8"))
                    if not isinstance(detail, dict):
                        raise ValueError("Cached OSV advisory is not a JSON object")
                else:
                    detail = request_json(OSV_VULN_URL.format(vuln_id))
                    cache_path.write_text(
                        json.dumps(detail, ensure_ascii=False, indent=2), encoding="utf-8"
                    )
            except Exception as exc:
                eprint(f"[WARN] Could not expand {vuln_id}: {exc}")
                detail = hit

            key = stable_id(vuln_id, package, version)
            if key in seen:
                continue
            seen.add(key)

            references = detail.get("references", []) or []
            aliases = detail.get("aliases", []) or []
            reference_urls = [
                ref.get("url", "") for ref in references
                if isinstance(ref, dict) and ref.get("url")
            ]
            text_parts = [
                vuln_id, clean_text(detail.get("summary")), clean_text(detail.get("details")),
                "aliases: " + ", ".join(map(str, aliases)),
                f"affected package/version: {package}@{version}",
                "references: " + " ".join(reference_urls),
            ]
            docs.append({
                "doc_id": stable_id("osv", vuln_id, package, version),
                "doc_type": "osv_advisory",
                "source": "OSV",
                "title": clean_text(detail.get("summary")) or vuln_id,
                "evidence_kind": (
                    "malicious_package" if vuln_id.lower().startswith("mal-")
                    else "vulnerability_or_advisory"
                ),
                "advisory_id": vuln_id,
                "package": package,
                "version": version,
                "aliases": aliases,
                "affected": detail.get("affected", []) or [],
                "references": reference_urls,
                "published": clean_text(detail.get("published")),
                "modified": clean_text(detail.get("modified")),
                "text": "\n".join(part for part in text_parts if part.strip()),
            })
    return docs


def build_query_text(
    update: dict[str, str], findings: list[dict[str, str]]
) -> str:
    parts = [update.get("package", ""), update.get("old_version", ""), update.get("new_version", "")]
    for finding in findings:
        parts.extend([
            finding.get("signal", ""), finding.get("file", ""),
            finding.get("snippet", ""), finding.get("matched_text", ""),
        ])
    return " ".join(parts)


def evidence_score(
    query: str, package: str, version: str, doc: dict[str, Any]
) -> float:
    query_tokens = split_tokens(query)
    document_tokens = split_tokens(clean_text(doc.get("text")))
    overlap = len(query_tokens & document_tokens)
    overlap_ratio = overlap / len(query_tokens) if query_tokens else 0.0
    score = min(35.0, overlap * 2.5) + overlap_ratio * 35.0

    if clean_text(doc.get("package")) == package:
        score += 30.0
    if clean_text(doc.get("version")) == version:
        score += 20.0
    if doc.get("doc_type") == "osv_advisory":
        score += 5.0
    elif doc.get("doc_type") == "local_security_intelligence":
        score += 3.0
    return round(score, 4)


def build_contexts(
    feature_rows: list[dict[str, str]],
    findings_rows: list[dict[str, str]],
    evidence_docs: list[dict[str, Any]],
    top_k: int,
    risk_rows: list[dict[str, str]] | None = None,
) -> list[dict[str, Any]]:
    successful = [row for row in feature_rows if row.get("status") == "ok"]
    findings_by_update: dict[tuple[str, str, str], list[dict[str, str]]] = defaultdict(list)
    for finding in findings_rows:
        key = (
            finding.get("package", ""), finding.get("old_version", ""),
            finding.get("new_version", ""),
        )
        findings_by_update[key].append(finding)

    risk_map: dict[tuple[str, str, str], dict[str, str]] = {}
    for row in risk_rows or []:
        key = (row.get("package", ""), row.get("old_version", ""), row.get("new_version", ""))
        risk_map[key] = row

    contexts: list[dict[str, Any]] = []
    for row in successful:
        package = row.get("package", "")
        old_version = row.get("old_version", "")
        new_version = row.get("new_version", "")
        key = (package, old_version, new_version)
        findings = findings_by_update.get(key, [])
        query = build_query_text(row, findings)
        query_tokens = split_tokens(query)

        ranked: list[tuple[float, dict[str, Any]]] = []
        for doc in evidence_docs:
            score = evidence_score(query, package, new_version, doc)
            same_package = clean_text(doc.get("package")) == package
            doc_tokens = split_tokens(clean_text(doc.get("text")))
            overlap = len(query_tokens & doc_tokens)
            # Do not present weak, unrelated corpus entries as supporting evidence.
            if score >= 25.0 or (same_package and overlap >= 1):
                ranked.append((score, doc))
        ranked.sort(key=lambda item: (-item[0], item[1].get("doc_id", "")))

        top_docs = []
        for score, doc in ranked[:top_k]:
            top_docs.append({
                "score": score,
                "doc_id": doc.get("doc_id"),
                "doc_type": doc.get("doc_type"),
                "source": doc.get("source"),
                "title": doc.get("title"),
                "advisory_id": doc.get("advisory_id", ""),
                "evidence_kind": doc.get("evidence_kind", "security_intelligence"),
                "package": doc.get("package", ""),
                "version": doc.get("version", ""),
                "published": doc.get("published", ""),
                "modified": doc.get("modified", ""),
                "references": doc.get("references", []),
                "evidence_text": doc.get("text", ""),
            })

        signal_counts = Counter(
            finding.get("signal", "") for finding in findings if finding.get("signal")
        )
        contexts.append({
            "package": package,
            "old_version": old_version,
            "new_version": new_version,
            "analysis_query": query,
            "risk_assessment": (
                {
                    "risk_score": risk_map[key].get("risk_score", ""),
                    "risk_level": risk_map[key].get("risk_level", ""),
                    "primary_category": risk_map[key].get("primary_category", ""),
                    "recommendation": risk_map[key].get("recommendation", ""),
                } if key in risk_map else None
            ),
            "findings": [
                {
                    "file": finding.get("file", ""),
                    "line_start": finding.get("line_start", ""),
                    "line_end": finding.get("line_end", ""),
                    "signal": finding.get("signal", ""),
                    "snippet": finding.get("snippet", ""),
                    "matched_text": finding.get("matched_text", ""),
                    "match_count": finding.get("match_count", ""),
                }
                for finding in findings
            ],
            "finding_signal_counts": dict(signal_counts),
            "retrieved_evidence": top_docs,
            "retrieval_note": (
                "Evidence ranking is a transparent lexical baseline; it is not a malware probability."
            ),
        })
    return contexts


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build SupplyGuard RAG contexts from features and security evidence."
    )
    parser.add_argument("--features", required=True)
    parser.add_argument("--findings", required=True)
    parser.add_argument(
        "--local-intel",
        default="",
        help="Optional historical CSV containing security-intelligence metadata.",
    )
    parser.add_argument("--output", default="data/supplyguard_rag_context_v1.jsonl")
    parser.add_argument("--corpus-output", default="data/supplyguard_security_corpus_v1.jsonl")
    parser.add_argument(
        "--risk-scores", default="",
        help="Optional risk_engine_v3 CSV to include in each RAG context record.",
    )
    parser.add_argument("--osv-cache", default="data/osv_cache")
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument(
        "--batch-size", type=int, default=100,
        help="OSV querybatch size (maximum 100 queries per request).",
    )
    parser.add_argument(
        "--skip-osv", action="store_true",
        help="Build contexts from local security-intelligence metadata only.",
    )
    args = parser.parse_args()

    features_path = Path(args.features)
    findings_path = Path(args.findings)
    output_path = Path(args.output)
    corpus_path = Path(args.corpus_output)
    cache_dir = Path(args.osv_cache)
    local_intel_path = Path(args.local_intel) if args.local_intel else None
    risk_path = Path(args.risk_scores) if args.risk_scores else None

    if not features_path.is_file():
        raise FileNotFoundError(f"Feature CSV not found: {features_path}")
    if not findings_path.is_file():
        raise FileNotFoundError(f"Findings CSV not found: {findings_path}")
    if local_intel_path is not None and not local_intel_path.is_file():
        raise FileNotFoundError(f"Local-intel CSV not found: {local_intel_path}")
    if risk_path is not None and not risk_path.is_file():
        raise FileNotFoundError(f"Risk-score CSV not found: {risk_path}")

    feature_rows = read_csv(features_path)
    findings_rows = read_csv(findings_path)
    risk_rows = read_csv(risk_path) if risk_path else []
    local_intel_rows = read_csv(local_intel_path) if local_intel_path else []

    successful = [row for row in feature_rows if row.get("status") == "ok"]
    updates: list[tuple[str, str]] = []
    for row in successful:
        package = row.get("package", "")
        old_version = row.get("old_version", "")
        new_version = row.get("new_version", "")
        if package and old_version:
            updates.append((package, old_version))
        if package and new_version:
            updates.append((package, new_version))

    print("=" * 72)
    print("SUPPLYGUARD — RAG EVIDENCE PIPELINE V1")
    print("=" * 72)
    print(f"Successful updates: {len(successful)}")
    print(f"Localized findings: {len(findings_rows)}")
    print(f"Unique package-version queries: {len(set(updates))}")

    local_docs = build_local_intel_docs(feature_rows + local_intel_rows)
    print(f"Local security-intelligence documents: {len(local_docs)}")

    osv_hits = query_osv_versions(updates, cache_dir, args.skip_osv, args.batch_size)
    osv_docs = expand_osv_details(osv_hits, cache_dir, args.skip_osv)
    print(f"OSV evidence documents: {len(osv_docs)}")

    corpus_by_id: dict[str, dict[str, Any]] = {}
    for doc in local_docs + osv_docs:
        corpus_by_id[doc["doc_id"]] = doc
    corpus = list(corpus_by_id.values())

    corpus_path.parent.mkdir(parents=True, exist_ok=True)
    with corpus_path.open("w", encoding="utf-8") as handle:
        for doc in corpus:
            handle.write(json.dumps(doc, ensure_ascii=False) + "\n")

    contexts = build_contexts(
        feature_rows, findings_rows, corpus, max(1, args.top_k), risk_rows
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        for context in contexts:
            handle.write(json.dumps(context, ensure_ascii=False) + "\n")

    print(f"Knowledge corpus: {corpus_path}")
    print(f"RAG contexts: {output_path}")
    print("=" * 72)
    print("Safety: no npm install, no npm run, no Node execution.")


if __name__ == "__main__":
    main()
