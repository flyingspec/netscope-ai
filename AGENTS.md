# AGENTS.md — NetScope AI

## 1. Project Overview

**Project:** NetScope AI  
**Type:** Deep Packet Inspection (DPI), Network Traffic Analysis and ML-Based Network Intelligence Platform.

NetScope AI is a network analysis platform built around a Java packet-processing engine, with Python-based machine learning capabilities and a React dashboard planned for later development.

The primary objective is to build a reliable, modular network packet analyzer with the functionality of the original Packet_analyzer project preserved and extended.

Reference repository:  
https://github.com/perryvegehan/Packet_analyzer

### Core technology stack

- Java 21 — packet processing and DPI engine.
- Maven — Java build management.
- Pcap4J or a justified custom PCAP implementation — packet capture and ingestion.
- Python — ML training, evaluation and inference.
- FastAPI — ML service.
- React — frontend dashboard.
- SQLite — initial persistence layer.
- JUnit 5 — automated testing.

Do not introduce additional infrastructure or dependencies without a technical justification.

---

## 2. Core Engineering Principles

These rules apply to every development task.

1. Preserve existing functionality unless a change is explicitly requested.
2. Prefer modifying existing implementations over creating duplicate implementations.
3. Avoid unnecessary rewrites and architectural changes.
4. Keep components modular, testable and maintainable.
5. Follow Java 21 conventions and established OOP principles.
6. Use meaningful class, method and variable names.
7. Handle malformed input, exceptions, resource cleanup and concurrency safely.
8. Do not introduce unnecessary abstractions.
9. Do not implement future-phase functionality prematurely.
10. Never claim a feature works unless it has been tested.

### Important

The original packet analyzer is the foundation of this project.

Machine learning must extend its capabilities, not replace, simplify or compromise its original packet-processing functionality.

A working DPI engine must remain operational even if the Python ML service or React frontend is unavailable.

---

## 3. Architecture Guidelines

Maintain clear separation between these components:

### Java engine

Responsible for:

- PCAP ingestion.
- Live packet capture when implemented.
- Ethernet and network-layer parsing.
- TCP, UDP and ICMP handling.
- Protocol identification.
- HTTP Host extraction when visible.
- TLS SNI extraction when visible.
- Flow tracking and connection management.
- Traffic filtering and policy evaluation.
- Multithreaded packet processing.
- Traffic statistics and reporting.
- Access-control integration.

### Python ML engine

Responsible for:

- Dataset preprocessing.
- Feature engineering.
- Model training.
- Model evaluation.
- Anomaly detection.
- Network traffic classification.
- Model explainability.
- Inference API.

### React frontend

Responsible for:

- Network traffic visualization.
- Device and connection monitoring.
- Access-control management.
- ML alerts and explanations.
- System status and reporting.

### Integration

Use well-defined interfaces and versioned data contracts.

Java packet processing must not depend synchronously on ML inference.

Use bounded queues, timeouts and graceful failure handling when integrating external services.

---

## 4. Networking and DPI Requirements

Preserve and progressively improve the following capabilities:

- Offline PCAP processing.
- Live packet capture.
- Ethernet frame parsing.
- IPv4 and IPv6 support.
- TCP and UDP parsing.
- ICMP parsing.
- Protocol identification.
- Bidirectional five-tuple flow tracking.
- Connection lifecycle management.
- HTTP Host extraction.
- TLS ClientHello and SNI extraction when available.
- DNS query identification.
- Configurable traffic filtering.
- Packet statistics and reporting.
- Malformed and truncated packet handling.

Respect protocol length fields and packet boundaries.

Do not assume encrypted payloads are readable.

Do not claim that HTTPS websites can always be identified: TLS encryption, ECH, QUIC and other protocol behaviors limit visibility.

Clearly distinguish unsupported, malformed, skipped, forwarded and dropped packets.

---

## 5. Concurrency and Performance

The Java engine is intended to support multithreaded packet processing.

When developing concurrency features:

- Use thread-safe shared state.
- Avoid unnecessary synchronization.
- Prefer bounded producer-consumer queues.
- Implement backpressure.
- Ensure safe shutdown of worker threads.
- Avoid packet loss caused by race conditions.
- Maintain consistent flow assignment where required.
- Avoid blocking the packet capture thread on slow downstream processing.

Do not claim performance improvements without benchmarks.

Measure throughput, processing latency, resource utilization and packet loss where applicable.

---

## 6. Website Access Control and Security

The planned access-control system should support:

- Device identification.
- Per-device domain policies.
- Allow and deny rules.
- Block and unblock operations.
- Temporary policies.
- Policy expiration.
- Audit logs.
- Enforcement status reporting.

Actual blocking must be performed through a real, tested enforcement mechanism.

A UI toggle or passive packet analyzer does not constitute actual blocking.

Potential enforcement technologies:

- Windows: Windows Filtering Platform or another verified OS-level mechanism.
- Linux gateway: nftables and an appropriate DNS filtering component.

Important limitations:

- DNS filtering can be bypassed through alternative DNS or encrypted DNS.
- HTTPS hides application content.
- TLS SNI may be unavailable.
- IP-based blocking can affect unrelated services sharing an IP.
- Existing connections may require explicit handling.

Only implement network monitoring and enforcement on systems and networks the operator owns or is authorized to administer.

All enforcement changes must be scoped, logged, reversible and designed with recovery safeguards.

---

## 7. Machine Learning Guidelines

ML is an additional intelligence layer, not a dependency of the packet analyzer.

Potential models:

- Isolation Forest for anomaly detection.
- Random Forest for supervised classification.
- XGBoost for supervised classification.
- SHAP for model explainability.
- DBSCAN or K-Means for exploratory clustering.

Potential datasets:

- CIC-IDS2017.
- UNSW-NB15.
- CIC IoT 2023.

ML development must include:

- Data inspection.
- Leakage prevention.
- Reproducible preprocessing.
- Appropriate train/validation/test splits.
- Class-wise precision, recall and F1.
- Confusion matrices.
- False-positive analysis.
- Appropriate ROC-AUC or PR-AUC metrics.

Never fabricate model accuracy or claim that an anomaly score proves malicious activity.

---

## 8. Development Workflow

For every task:

### Step 1 — Inspect

Before changing code:

- Inspect relevant existing classes and methods.
- Understand their callers and dependencies.
- Review existing tests.
- Identify the smallest set of files that need modification.

Do not reread the entire repository for a narrowly scoped task.

### Step 2 — Plan

For small, clearly defined changes, proceed directly.

For changes involving multiple components, architecture or dependencies, provide a concise implementation plan first.

### Step 3 — Implement

- Follow existing project conventions.
- Make focused changes.
- Avoid unrelated refactoring.
- Preserve existing functionality.
- Add appropriate error handling.

### Step 4 — Test

- Run relevant existing tests.
- Add regression tests for bugs fixed.
- Run the full test suite when practical.
- Verify both engine entry points when shared behavior is affected.
- Check Windows compatibility where relevant.

### Step 5 — Report

Provide a concise summary containing:

1. What changed.
2. Files modified.
3. Tests executed.
4. Actual test results.
5. Remaining limitations.
6. Next recommended step.

Do not repeat lengthy architectural explanations unless the task requires them.

---

## 9. Git and Branch Management

- Work on the existing development branch unless instructed otherwise.
- Do not commit directly to `main` unless explicitly authorized.
- Do not merge branches without approval.
- Do not discard uncommitted user changes.
- Do not force-push.
- Avoid unnecessary commits.
- Use descriptive commit messages.
- Do not delete existing branches or tags without permission.

Before destructive Git operations, request explicit approval.

---

## 10. Testing and Quality Requirements

Every meaningful feature must have appropriate tests.

Prioritize:

- Unit tests.
- Integration tests.
- Regression tests.
- Malformed input tests.
- Boundary-condition tests.
- Concurrency tests.
- End-to-end tests where appropriate.

Tests must verify actual behavior rather than simply asserting that methods execute without exceptions.

Do not weaken or remove existing tests to make the suite pass.

If a test fails:

1. Identify the underlying cause.
2. Determine whether the failure is caused by new or existing code.
3. Fix the underlying issue where within scope.
4. Report unresolved failures honestly.

---

## 11. Current Development Status

The project has an existing Java implementation and is undergoing Phase 1 validation and hardening.

The `phase-1-offline-tests` branch includes synthetic PCAP testing and Windows GitHub Actions validation.

The latest audit identified these outstanding issues:

1. PcapReader error handling may confuse truncated records with clean EOF.
2. Packet accounting does not consistently include unsupported protocols.
3. IPv4 and UDP payload-length calculations need correction.
4. ICMP type and code parsing is incomplete.
5. CLI error handling differs between the two engine entry points.
6. Malformed and truncated PCAP tests are missing.
7. The Pcap4J versus custom PCAP reader decision needs documentation.

These are audit findings, not assumptions that the issues have already been fixed.

### Immediate milestone

**Phase 1.1 — Foundation Hardening**

Resolve and verify the outstanding issues before Phase 2.

Do not begin Phase 2 without explicit user approval.

Maintain `PROGRESS.md` as the source of truth for completed work, current milestones, outstanding issues and next steps.

---

## 12. Phase Boundaries

Follow the project's approved development roadmap.

The intended progression is:

1. Java foundation and offline PCAP processing.
2. DPI improvements and flow tracking.
3. Concurrency and performance.
4. Local live capture and access control.
5. ML development and evaluation.
6. Java/Python integration.
7. React dashboard.
8. Linux gateway deployment.
9. Testing, benchmarking and release preparation.

Do not interpret this list as permission to implement all phases in one session.

Complete the current milestone, report results and wait for approval before advancing to the next major phase.

---

## 13. Documentation

Keep documentation synchronized with actual implementation.

Important project documents:

- `PROJECT_OVERVIEW.md`
- `SYSTEM_ARCHITECTURE.md`
- `FEATURE_REQUIREMENTS.md`
- `DEVELOPMENT_ROADMAP.md`
- `PROGRESS.md`
- `CODEX_RULES.md`

Do not invent implementation details or mark planned features as completed.

When architecture changes, update the relevant documentation.

---

## 14. Communication and Token Efficiency

The user prefers precise engineering execution over lengthy explanations.

Therefore:

- Avoid vague implementation plans.
- Avoid repeatedly asking questions already answered in repository documentation.
- Avoid unnecessary summaries of existing context.
- Do not generate large documentation files unless requested or genuinely needed.

Prefer concise, actionable reports.

Ask questions only when a missing decision materially affects correctness or architecture.

Never silently make major architectural decisions.

Do not spend tokens repeatedly explaining the same constraints.

Primary objective: deliver working, tested and maintainable software with minimal unnecessary changes.