import argparse
import csv
import json
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

FIELDS = [
    "package",
    "old_version",
    "new_version",
    "label",
    "attack_id",
    "old_url",
    "chosen_new_url",
    "historical_new_url",
    "artifact_source",
]


def npm_tarball(package, version):
    package_path = urllib.parse.quote(package, safe="@")
    version_path = urllib.parse.quote(version, safe="")
    url = f"https://registry.npmjs.org/{package_path}/{version_path}"
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "SupplyGuard/1.0",
            "Accept": "application/json",
        },
    )

    with urllib.request.urlopen(request, timeout=20) as response:
        if urlparse(response.geturl()).hostname != "registry.npmjs.org":
            raise ValueError("Unexpected npm registry host")
        metadata = json.loads(response.read().decode("utf-8"))

    tarball = metadata.get("dist", {}).get("tarball", "")
    parsed = urlparse(tarball)

    if parsed.scheme != "https" or parsed.hostname != "registry.npmjs.org":
        raise ValueError(f"Refusing unexpected tarball URL: {tarball}")

    return tarball


def outputs_ready(paths, allow_empty=()):
    """Check that expected outputs exist; some valid files may be empty."""
    allow_empty = {path.resolve() for path in allow_empty}

    for path in paths:
        if not path.is_file():
            return False
        if path.resolve() not in allow_empty and path.stat().st_size == 0:
            return False

    return True


def run_stage(command, root, outputs, stage_name, allow_empty=()):
    """Always rerun a stage and verify that it produces its outputs."""
    print(f"\n[run] {stage_name}", flush=True)
    print(">", " ".join(map(str, command)), flush=True)

    # Remove previous outputs so stale files cannot pass validation.
    for path in outputs:
        if path.is_file():
            path.unlink()

    subprocess.run(command, cwd=root, check=True)

    if not outputs_ready(outputs, allow_empty=allow_empty):
        expected = ", ".join(str(path) for path in outputs)
        raise RuntimeError(
            f"{stage_name} did not produce all expected outputs: {expected}"
        )



def read_jsonl_records(path):
    """Read JSONL records, ignoring blank lines."""
    records = []
    if not path.is_file():
        return records
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if line.strip():
            records.append(json.loads(line))
    return records


def read_first_csv_row(path):
    """Return the first CSV data row, or an empty dictionary."""
    if not path.is_file():
        return {}
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        return next(csv.DictReader(handle), {}) or {}


def display_terminal_report(item, risk_path, rag_path, reasoning_path):
    """Print a consolidated, human-readable assessment after all stages pass."""
    risk = read_first_csv_row(risk_path)
    rag_records = read_jsonl_records(rag_path)
    reasoning_records = read_jsonl_records(reasoning_path)
    rag_data = rag_records[0] if rag_records else {}
    llm_data = reasoning_records[0] if reasoning_records else {}
    llm_reasoning = llm_data.get("reasoning") or {}
    risk_assessment = (
        llm_data.get("risk_assessment")
        or rag_data.get("risk_assessment")
        or {}
    )

    def value(primary, fallback="Not available"):
        return primary if primary not in (None, "") else fallback

    def section(title):
        print("\n" + "-" * 60)
        print(title.center(60))
        print("-" * 60)

    repository = item.get("repository", "Not available")
    pr_number = item.get("pullRequestNumber", "Not available")
    pr_url = item.get("pullRequestUrl", "")
    package = value(risk.get("package"), item.get("packageName", "Not available"))
    old_version = value(risk.get("old_version"), item.get("oldVersion", "Not available"))
    new_version = value(risk.get("new_version"), item.get("newVersion", "Not available"))
    score = value(risk.get("risk_score"), risk_assessment.get("risk_score"))
    level = value(risk.get("risk_level"), risk_assessment.get("risk_level"))
    primary = value(risk.get("primary_category"), risk_assessment.get("primary_category"))
    recommendation = value(risk.get("recommendation"), risk_assessment.get("recommendation"))
    findings = rag_data.get("findings") or []
    evidence = rag_data.get("retrieved_evidence") or []
    signals = [s.strip() for s in (risk.get("triggered_signals") or "").split(";") if s.strip()]
    model = value(llm_data.get("model"))
    assessment = value(llm_reasoning.get("assessment"))
    summary = value(llm_reasoning.get("summary"))
    llm_recommendation = value(llm_reasoning.get("recommendation"))

    print("\n" + "=" * 60)
    print("SUPPLYGUARD AI — DEPENDENCY SECURITY ASSESSMENT".center(60))
    print("=" * 60)
    print(f"Repository  : {repository}")
    print(f"Pull Request: #{pr_number}")
    if pr_url:
        print(f"PR URL      : {pr_url}")
    print(f"Package     : {package}")
    print(f"Version     : {old_version} -> {new_version}")

    section("RISK ASSESSMENT")
    print(f"Risk Score       : {score}")
    print(f"Risk Level       : {level}")
    print(f"Primary Category : {primary}")
    print(f"Localized Findings: {len(findings)}")
    print(f"Triggered Signals : {', '.join(signals) if signals else 'None'}")
    print("Risk Engine Recommendation:")
    print(f"  {recommendation}")

    section("RAG SECURITY EVIDENCE")
    print(f"Retrieved Evidence Records: {len(evidence)}")
    print(f"Findings Supplied to RAG  : {len(findings)}")
    retrieval_note = rag_data.get("retrieval_note")
    if retrieval_note:
        print(f"Retrieval Note: {retrieval_note}")
    if evidence:
        for index, record in enumerate(evidence[:5], 1):
            if isinstance(record, dict):
                label = record.get("title") or record.get("id") or record.get("source") or f"Evidence {index}"
                print(f"  {index}. {label}")
            else:
                print(f"  {index}. {str(record)[:180]}")
    else:
        print("No matching evidence records were retrieved.")

    section("GEMINI AI REASONING")
    print(f"Model      : {model}")
    print(f"Assessment : {assessment}")
    print(f"Status     : {value(llm_data.get('interaction_status'))}")
    print("Summary:")
    print(f"  {summary}")
    reasoning_points = llm_reasoning.get("reasoning") or []
    if reasoning_points:
        print("Reasoning:")
        for point in reasoning_points:
            print(f"  - {point}")
    print("Gemini Recommendation:")
    print(f"  {llm_recommendation}")
    limitations = llm_reasoning.get("evidence_limitations") or []
    if limitations:
        print("Evidence Limitations:")
        for limitation in limitations:
            print(f"  - {limitation}")

    section("FINAL REVIEW GUIDANCE")
    print("No automated assessment can guarantee that a dependency is safe.")
    print("Review the code diff, available advisories, and run appropriate")
    print("functional and regression tests before adopting the update.")
    print("\n" + "=" * 60)
    print("SUPPLYGUARD ANALYSIS COMPLETED".center(60))
    print("=" * 60 + "\n")

def main():
    parser = argparse.ArgumentParser(
        description="Run or resume one queued SupplyGuard dependency update."
    )
    parser.add_argument(
        "--queue",
        default=(
            r"..\SupplyGuard_GitHub_Webhook_V1"
            r"\supplyguard-github-webhook\data"
            r"\github_dependency_update_queue.jsonl"
        ),
        help="Path to the webhook JSONL queue.",
    )
    parser.add_argument(
        "--line",
        type=int,
        default=1,
        help="1-based queue record number.",
    )
    args = parser.parse_args()

    root = Path(__file__).resolve().parent
    queue = Path(args.queue)

    if not queue.is_absolute():
        queue = (Path.cwd() / queue).resolve()

    records = [
        json.loads(line)
        for line in queue.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    if args.line < 1 or args.line > len(records):
        raise SystemExit(
            f"Queue has {len(records)} records; requested line {args.line}."
        )

    item = records[args.line - 1]
    package = item["packageName"]
    old_version = item["oldVersion"]
    new_version = item["newVersion"]

    def safe(value):
        return re.sub(r"[^A-Za-z0-9._-]+", "_", str(value))

    job_name = safe(
        f"pr{item.get('pullRequestNumber', 'unknown')}_"
        f"{package}_{old_version}_to_{new_version}"
    )
    job = root / "data" / "webhook_jobs" / job_name
    job.mkdir(parents=True, exist_ok=True)

    candidate = job / "candidate.csv"
    webhook_record = job / "webhook_record.json"

    # Refresh webhook inputs for this execution.
    old_url = npm_tarball(package, old_version)
    new_url = npm_tarball(package, new_version)

    with candidate.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerow(
            {
                "package": package,
                "old_version": old_version,
                "new_version": new_version,
                "label": "",
                "attack_id": "",
                "old_url": old_url,
                "chosen_new_url": new_url,
                "historical_new_url": "",
                "artifact_source": "github_pr_webhook",
            }
        )

    webhook_record.write_text(
        json.dumps(item, indent=2), encoding="utf-8"
    )

    py = sys.executable

    features = job / "features.csv"
    findings = job / "findings.csv"
    risk = job / "risk_scores.csv"
    contributions = job / "finding_risk_contributions.csv"
    rag = job / "rag_context.jsonl"
    corpus = job / "security_corpus.jsonl"
    osv_cache = job / "osv_cache"
    archive_cache = job / "archive_cache"
    reasoning = job / "llm_reasoning.jsonl"
    prompts = job / "prompts.jsonl"
    local_intel = root / "data" / "supplyguard_security_features_v3.csv"

    run_stage(
        [
            py, "build_security_features_v3.py",
            "--candidates", str(candidate),
            "--output", str(features),
            "--findings-output", str(findings),
            "--per-class", "0",
            "--workers", "1",
            "--cache", str(archive_cache),
        ],
        root,
        [features, findings],
        "Feature extraction",
    )

    run_stage(
        [
            py, "risk_engine_v3.py",
            "--features", str(features),
            "--findings", str(findings),
            "--output", str(risk),
            "--finding-output", str(contributions),
        ],
        root,
        [risk, contributions],
        "Risk scoring",
    )

    rag_command = [
        py, "rag/rag_pipeline_v1.py",
        "--features", str(features),
        "--findings", str(findings),
        "--risk-scores", str(risk),
        "--output", str(rag),
        "--corpus-output", str(corpus),
        "--osv-cache", str(osv_cache),
        "--top-k", "5",
    ]

    if local_intel.is_file():
        rag_command.extend(["--local-intel", str(local_intel)])
    else:
        print(
            f"[warning] Historical security-intelligence CSV not found: "
            f"{local_intel}. RAG will run without it.",
            flush=True,
        )

    run_stage(
        rag_command,
        root,
        [rag, corpus],
        "RAG evidence retrieval",
        allow_empty=[corpus],
    )

    run_stage(
        [
            py, "llm_reasoner_v4.py",
            "--input", str(rag),
            "--output", str(reasoning),
            "--prompts-output", str(prompts),
            "--limit", "1",
            "--run",
        ],
        root,
        [reasoning, prompts],
        "LLM reasoning",
    )

    report = {
        "status": "completed",
        "repository": item.get("repository"),
        "pullRequestNumber": item.get("pullRequestNumber"),
        "pullRequestUrl": item.get("pullRequestUrl"),
        "package": package,
        "oldVersion": old_version,
        "newVersion": new_version,
        "outputDirectory": str(job.resolve()),
    }

    report_path = job / "job_report.json"
    report_path.write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )

    print(f"\nSupplyGuard analysis completed. Outputs: {job}")
    print(f"Job report: {report_path}")
    display_terminal_report(item, risk, rag, reasoning)


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        ValueError,
        KeyError,
        json.JSONDecodeError,
        subprocess.CalledProcessError,
        RuntimeError,
    ) as exc:
        raise SystemExit(f"SupplyGuard bridge failed: {exc}")
