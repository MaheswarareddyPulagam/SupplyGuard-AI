# SupplyGuard AI
### AI-Powered Dependency Update Security Analyzer

**Understand what changed in a dependency update before trusting it.**

Modern applications depend on hundreds of third-party packages. Updating them is part of everyday development, but a new release can introduce more than bug fixes. It may contain unexpected code changes, new dependencies, modified lifecycle scripts, or security-sensitive behavior.

The problem is that reviewing all these changes manually takes time, and a version number or vulnerability scan alone may not explain what actually changed.

**SupplyGuard AI explores a different approach:** combining static security analysis, risk scoring, Retrieval-Augmented Generation (RAG), and LLM-based reasoning to make dependency updates easier to investigate and understand.

Rather than asking an LLM to judge an entire package on its own, SupplyGuard first collects structured findings and supporting security context, then uses Gemini to explain what those findings may mean.

---

## Why SupplyGuard AI?

A dependency update deserves more than a simple version comparison.

SupplyGuard focuses on questions such as:

- What files were added, modified, or removed?
- Did the update introduce security-sensitive code patterns?
- Which files and code locations contributed to the findings?
- Is there relevant security intelligence for the exact package version?
- Why did the update receive its particular risk classification?
- What should a developer investigate before adopting the update?

The goal is not to automatically label every unusual code change as malicious. It is to give developers useful evidence and a clearer starting point for security review.

## How It Works

SupplyGuard follows a modular pipeline that takes a dependency update from a GitHub pull request to an explainable assessment.

### 1. GitHub Pull Request Monitoring

The workflow starts when a repository receives a pull request involving supported dependency manifests.

A Spring Boot webhook service receives the GitHub event, validates its webhook signature, identifies dependency changes, and extracts relevant repository and package information.

Accepted events are recorded as JSON Lines (JSONL) jobs for downstream processing.

### 2. Package Retrieval and Version Comparison

The Python analysis pipeline retrieves the relevant package versions and compares their contents.

It examines changes across package files and metadata, including:

- Added, modified, and deleted files.
- Dependency and package configuration changes.
- Changes to lifecycle scripts.
- Security-sensitive code patterns.

Package contents are inspected as data. The analysis does not need to install or execute the package to identify the documented static indicators.

### 3. Static Security Analysis

This is where SupplyGuard moves beyond a basic version comparison.

The analyzer extracts security-relevant signals, including patterns associated with:

- Dynamic code execution.
- Process invocation.
- Filesystem operations.
- Network and HTTP-related access.
- Environment-variable access.
- Obfuscation indicators.
- Dependency and lifecycle-script changes.

Findings retain information such as the affected file, line range, matched code, and detected signal.

This makes it easier to investigate where a security concern originated instead of receiving only a generic warning.

### 4. Risk Scoring and Localization

Detected findings are passed to a dedicated risk engine.

Rather than treating every pattern equally, the engine considers signal weights, file context, semantic context, repeated findings, and combinations of security indicators.

It produces:

- A package-level engineering risk score.
- A LOW, MEDIUM, HIGH, or CRITICAL classification.
- Contributing security signals.
- Finding-level score contributions.
- Relevant file locations.
- A review recommendation.

**Important:** The risk score is an engineering prioritization score, not a probability that a package is malicious.

### 5. Retrieval-Augmented Generation (RAG)

Static findings tell us what the analyzer observed. Security intelligence helps put those observations into context.

SupplyGuard's RAG component:

1. Builds a retrieval query using package information, old and new versions, and static findings.
2. Queries OSV for relevant npm package-version security information.
3. Optionally incorporates available local security-intelligence records.
4. Ranks candidate evidence using token overlap, package matching, version matching, and source relevance.
5. Produces a structured context containing the most relevant retrieved evidence.

An important distinction is maintained between evidence for the exact new version, the old version, and related packages.

When no relevant evidence is available, the system preserves that uncertainty instead of manufacturing supporting information.

### 6. Gemini-Based LLM Reasoning

This is the final intelligence layer.

The Gemini model receives a structured analysis record containing:

- Package and version information.
- Risk assessment.
- Static findings and localized code information.
- Retrieved security evidence.
- Retrieval notes.

The LLM is guided by explicit reasoning instructions:

- Separate observed facts from interpretations.
- Never treat an individual security signal as proof of malicious behavior.
- Give priority to evidence matching the exact package version.
- Distinguish vulnerability-fix context from malicious-update evidence.
- Never invent CVEs, advisories, or attack behavior.
- Never declare an update safe merely because no findings or evidence were retrieved.

The response follows a defined JSON schema containing the assessment, observed changes, evidence, reasoning, key location, and recommendation.

The implementation also includes retry handling, a configurable fallback model, and per-item success/failure tracking.

### 7. Explainable Security Assessment

The pipeline brings the results together into a developer-readable assessment.

Instead of returning only a risk label, the output preserves the information behind that label:

- What changed.
- What security signals were identified.
- Where those signals occurred.
- How the risk score was calculated.
- What relevant security evidence was retrieved.
- How the LLM interpreted the available information.
- What should be reviewed next.

---

## Architecture

```mermaid
flowchart TD
    A[GitHub Pull Request] --> B[Spring Boot Webhook]
    B --> C[Signature Validation]
    C --> D[JSONL Job Queue]
    D --> E[Python Package Analysis]
    E --> F[Version Diff and Feature Extraction]
    F --> G[Risk Scoring and Localization]
    G --> H[RAG Evidence Retrieval]
    I[OSV Security Advisories] --> H
    J[Local Security Intelligence] --> H
    H --> K[Gemini LLM Reasoning]
    K --> L[Structured Security Assessment]
    G --> L
```

## Technology Stack

| Component | Technologies |
|---|---|
| Backend and event handling | Java, Spring Boot |
| Analysis pipeline | Python |
| LLM | Google Gemini |
| AI architecture | RAG, context-grounded LLM reasoning |
| Security intelligence | OSV API, local security data |
| Data exchange | JSON, JSONL, CSV |
| Integration | GitHub Webhooks |
| Security analysis | Static feature extraction and risk scoring |

## Project Structure
<img width="985" height="616" alt="image" src="https://github.com/user-attachments/assets/9c8955eb-b026-4a0d-80cb-b5900463c659" />

| File / Module | Responsibility |
|---|---|
| `src/` | Java backend and webhook service |
| `data/` | Analysis data and generated artifacts |
| `build_security_features_v3.py` | Static security feature extraction |
| `risk_engine_v3.py` | Finding-based risk scoring |
| `rag_pipeline_v1.py` | Security evidence retrieval |
| `llm_reasoner_v4.py` | Gemini-based reasoning |
| `supplyguard_webhook_bridge.py` | Python analysis orchestration |
| `job_report.json` | Example job report |

## Evaluation and Observations

SupplyGuard has been exercised against dependency-update pull requests, including the following documented cases.

| Test case | Observed result |
|---|---|
| `socket.io` 4.8.3 → 4.8.4 | End-to-end assessment demonstrated |
| `cors` 2.8.5 → 2.8.6 | Webhook processing and feature extraction completed; zero-finding risk-stage edge case identified |

In the documented `socket.io` test:

- Six static findings were generated.
- The engineering risk score was 10.45.
- The classification was LOW.
- No external evidence entries were retrieved for that run.
- Gemini explained the observed patterns while acknowledging the absence of external evidence.

This is an important design principle: no retrieved evidence does not mean no security risk.

output observed:
<img width="1031" height="650" alt="image" src="https://github.com/user-attachments/assets/c2d4817b-4738-497b-8546-abf3d1ff2384" />


## Current Scope and Limitations

SupplyGuard AI is a research and engineering prototype, not a replacement for established security scanners or manual security review.

Current limitations include:

- The demonstrated workflow focuses on npm/JavaScript dependencies.
- Static analysis recognizes a finite set of patterns and may miss obfuscated or indirect behavior.
- Legitimate APIs may trigger findings and require contextual review.
- RAG quality depends on the coverage and freshness of available security intelligence.
- LLM-generated explanations require validation against the underlying findings and evidence.
- The documented evaluation contains only two pull-request test cases and does not establish statistical detection accuracy.
- Production deployment, high availability, and operational monitoring have not been established.

## Future Improvements

Some areas worth exploring next:

- Broader evaluation using independently verified benign, vulnerable, and malicious package updates.
- Calibration of risk weights against labelled test cases.
- Improved handling of zero-finding updates.
- Expanded package ecosystem support.
- Stronger retrieval coverage and evidence validation.
- More comprehensive integration testing and production deployment.

## What Makes This Project Different?

SupplyGuard is built around a simple engineering principle:

**AI should explain security evidence, not replace it with guesses.**

By combining deterministic analysis, transparent risk scoring, contextual retrieval, and structured LLM reasoning, the project explores how AI can make software dependency security reviews more understandable and actionable.
