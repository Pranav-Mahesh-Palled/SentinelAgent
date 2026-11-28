# SentinelAgent — AVALANCHE 2026 Final Paper Presentation

**Symposium:** AVALANCHE 2026 — National Level Technical Symposium  
**Department:** Department of Computer Science and Engineering  
**Institution:** KLS Gogte Institute of Technology, Belagavi — 590008, Karnataka, India  
**Paper ID:** `CSET201`  
**Track:** `Track 02 — Cybersecurity, Blockchain, Computer Networks & IoT`  
**Accepted Paper Title:** *Design and Implementation of SentinelAgent: An AI-Assisted Framework for Cybersecurity Incident Investigation and Human-Approved Response Simulation*  

---

## 👥 Authors & Project Guide

| Role | Name | Identifier | Affiliation |
| :--- | :--- | :--- | :--- |
| **Student Presenter & Author** | Pranav Mahesh Palled | USN: `24u0237` • `24u0237@students.git.edu` | Dept. of CSE, KLS GIT |
| **Student Co-Author** | Omkar Gurav | USN: `24u0309` • `24u0309@students.git.edu` | Dept. of CSE, KLS GIT |
| **Project Guide** | Dr. Sanjeev S. Sannakki | Professor, Dept. of CSE | KLS Gogte Institute of Technology |

---

## 📦 Presentation Deliverables Manifest

All final presentation artifacts are located in `docs/avalanche_submissions/presentation/`:

```
docs/avalanche_submissions/presentation/
├── SentinelAgent_AVALANCHE_2026_CSET201_Pranav_Omkar.pptx   # Master editable PowerPoint presentation (14 slides, 16:9 widescreen)
├── SentinelAgent_AVALANCHE_2026_CSET201_Pranav_Omkar.pdf    # Direct high-fidelity PDF presentation export
├── generate_presentation.py                                 # Automated python-pptx presentation generation script
├── export_presentation.py                                   # Automated PowerPoint COM export to PDF, PNGs & contact sheet
├── contact_sheet.png                                        # Visual contact sheet / montage of all 14 slides
├── README.md                                                # Complete documentation, presentation guide & Q&A defense
└── slides/                                                  # 14 high-resolution 1080p slide image renders
    ├── slide_01.png                                         # Slide 1: Title & Event Metadata
    ├── slide_02.png                                         # Slide 2: SOC Operational Crisis & Problem Context
    ├── slide_03.png                                         # Slide 3: Research Gap & SentinelAgent Objectives
    ├── slide_04.png                                         # Slide 4: System Architecture & Network Segmentation (Native Diagram)
    ├── slide_05.png                                         # Slide 5: Ingestion & Sliding-Window Feature Engineering
    ├── slide_06.png                                         # Slide 6: Dual Threat Detection: Rules + Isolation Forest
    ├── slide_07.png                                         # Slide 7: AI-Assisted Investigation Agent: Two-Phase Lifecycle
    ├── slide_08.png                                         # Slide 8: Evidence Provenance Barrier & Memory Quarantine
    ├── slide_09.png                                         # Slide 9: End-to-End Incident Workflow Sequence (Native Diagram)
    ├── slide_10.png                                         # Slide 10: Human Governance & Response Simulation
    ├── slide_11.png                                         # Slide 11: Post-Execution Verification & Trigger Immutability (Native Diagram)
    ├── slide_12.png                                         # Slide 12: Implementation & Technology Stack
    ├── slide_13.png                                         # Slide 13: Empirical Evaluation & Verification Results
    └── slide_14.png                                         # Slide 14: Limitations, Future Roadmap & Conclusion
```

---

## 🎨 Design System & Visual Guidelines

The presentation adheres strictly to modern academic and professional cybersecurity visual standards:
- **Aspect Ratio:** 16:9 Widescreen (`13.333" x 7.5"`).
- **Background & Canvas:** Deep Cybersecurity Slate/Navy (`#0B1120`), giving high technical contrast without visual glare.
- **Card Surfaces:** Semi-dark container cards (`#162032`) bordered by subtle slate boundaries (`#334155`).
- **Color Coding:**
  - `Cyan (#38BDF8)`: Primary technical components, features, and active flow states.
  - `Emerald (#10B981)`: Verification engines, integrity mechanisms, security invariants, passing test suites.
  - `Amber (#F59E0B)`: Rule engine thresholds, sliding window parameters, academic limitations.
  - `Crimson (#EF4444)`: Attack vectors, alert fatigue crisis, brute-force indicators, unconstrained LLM risks.
  - `Purple (#A855F7)`: AI reasoning, Gemini model integration, two-phase investigation.
- **High-Contrast Typography:**
  - Headings: Bold Pure White (`#FFFFFF`) in `Segoe UI`.
  - Body Text: High-contrast Light Slate (`#E2E8F0`), ensuring clear visibility on event projectors.
  - Code / Math: Bold Consolas in `Cyan` or `Emerald`.
- **Native Vector Diagrams:** Critical architecture, workflow, and lifecycle schematics are constructed directly using native PowerPoint shapes and connectors for sharp projector readability without text blur or overlap:
  - Slide 4: **System Architecture & Network Topology** — six Docker services across five Docker bridge networks: three internal, one ingress and one egress, with a dedicated egress bridge for API and worker services.
  - Slide 9: **End-to-End Workflow Sequence** — 11 verified sequential pipeline stages from ingestion to audit sealing.
  - Slide 11: **Response Lifecycle State Machine** — 6 distinct linear lifecycle states (1. Proposal → 2. Approval → 3. Outbox → 4. Simulation → 5. Verification → 6. Audit Event Recorded).

---

## 📊 Complete Slide Structure & Narrative Breakdown

### Slide 1: Title & Event Metadata
- **Header:** AVALANCHE 2026 National Level Technical Symposium | CSE Final Paper Presentation.
- **Identification:** Paper ID `CSET201` | Track `02 — Cybersecurity, Blockchain, Computer Networks & IoT`.
- **Title:** *Design and Implementation of SentinelAgent: An AI-Assisted Framework for Cybersecurity Incident Investigation and Human-Approved Response Simulation*.
- **Authors & Guide:** Pranav Mahesh Palled (`24u0237`), Omkar Gurav (`24u0309`), Dr. Sanjeev S. Sannakki (Professor, Dept. of CSE, KLS GIT).
- **Affiliation:** KLS Gogte Institute of Technology, Belagavi, Karnataka.

### Slide 2: The Operational Crisis in Modern Security Operations Centers
- **Column 1 (Telemetry Volume):** Enterprise networks ingest continuous authentication and security telemetry across multi-tier servers; overwhelming alert volumes and high rates of non-critical events induce cognitive fatigue, obscuring stealthy or distributed intrusions; manual triaging delays detection, extending attacker dwell time.
- **Column 2 (Triage Bottleneck):** Analysts manually query disparate databases, SSH authentication histories, IP reputation feeds, and user baselines; synthesizing timelines and incident hypotheses manually is repetitive and varies significantly across analyst shifts; correlating low-level system logs to formal frameworks like MITRE ATT&CK requires time-consuming manual analysis.
- **Column 3 (Automation Risks):** The autonomous AI dilemma; granting LLMs write permissions to firewalls or routing tables creates severe operational hazards from ungrounded decisions; adversaries can manipulate agent behavior by embedding malicious instructions within usernames or telemetry payloads; rule-based playbooks lack semantic flexibility, while unconstrained autonomous agents lack deterministic safety bounds.

### Slide 3: Research Gap & Architectural Objectives
- **Gaps Addressed:**
  1. *Unconstrained Agent Execution* $\rightarrow$ **Pillar 1:** Constrained Read-Only Investigation (4 query tools, max 5 rounds ceiling; AI-assisted analysis without system mutation).
  2. *Hallucinated Citations & Entity Drift* $\rightarrow$ **Pillar 2:** Server-Authoritative Provenance Barrier (`AuthorizedProvenanceSet` tracking retrieved primary keys; reduces unsupported evidence references).
  3. *Single-Operator Vulnerability* $\rightarrow$ **Pillar 3:** Two-Person Integrity (TPI: Proposer $\neq$ Approver via HTTP 403 separation, SHA-256 parameter digest locking).
  4. *Mutable Audit Trails* $\rightarrow$ **Pillar 4:** Trigger-Protected Audit Trails & Simulation Confinement (`simulated_blocklist_entries`, zero OS mutation; trigger-protected audit logging).

### Slide 4: System Architecture & Network Topology (Native Diagram)
- **Visual:** Native vector architecture schematic constructed directly with PowerPoint shapes.
- **Deployment Composition & Networks:** Six Docker services (`sentinel-frontend`, `sentinel-backend`, `sentinel-worker`, `sentinel-db`, `sentinel-migration`, `sentinel-testrunner`) deployed across five Docker bridge networks: three internal, one ingress and one egress.
- **Network Segmentation:** Three internal subnets (`sentinel_db_network`, `sentinel_frontend_network`, test network) with `internal: true` preventing internet routing; one network handles ingress; API and worker services access outbound connectivity through the dedicated egress bridge; backend has zero direct public inbound internet exposure.
- **External Provider Distinction:** Google Gemini is clearly distinguished as an external cloud API provider invoked via the egress bridge, not a local Docker service. AI investigation logic belongs to the backend application architecture.
- **Data Layer Least Privilege:** PostgreSQL 18.6 with 16 domain tables + 1 alembic version table; dedicated `sentinel_app_role` with zero `DELETE` privileges across application tables.
- **Controlled Cognitive Boundary:** Asynchronous FastAPI core with REST boundaries; AI agent has zero direct SQL connectivity (queries strictly through 4 read-only REST tools).

### Slide 5: Telemetry Ingestion & Sliding-Window Feature Engineering
- **RFC 5737 Synthetic Telemetry:** Synthetic SSH events matching SentinelAgent's implemented event schema; source IPs drawn strictly from RFC 5737 `TEST-NET` documentation-reserved ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), reserving safe IP ranges without touching routable live systems.
- **1-Minute UTC Sliding Windows:** Temporal aggregation of authentication attempts per source IP.
- **6-Dimensional Behavioral Feature Vector:**
  1. `total_attempts` ($N_{total}$): Total authentication requests in 60s window.
  2. `failed_login_count` ($N_{fail}$): Primary volumetric burst indicator.
  3. `successful_login_count` ($N_{succ}$): Successful authentications.
  4. `distinct_usernames` ($U_{dist}$): Unique accounts targeted (horizontal password spray detector).
  5. `failure_ratio` ($R_{fail} = N_{fail} / N_{total}$): Normalized density of attack traffic.
  6. `success_after_failures` ($S_{af} \in \{0, 1\}$): Binary compromise flag (failures followed by success).

### Slide 6: Dual Threat Detection Engine: Rules + Isolation Forest
- **Deterministic Rule Engine:** Configured behavioural signatures ($N_{fail} \ge 5$/min, or $U_{dist} \ge 3 \land N_{fail} \ge 3$; critical severity when $S_{af} = 1$); evaluates known signature patterns with predictable execution behavior.
- **Unsupervised Isolation Forest:** 100 base isolation trees, `random_state = 42`, `default_target_fpr = 0.05` is the configured quantile/threshold target, not an independently measured empirical false-positive rate. Flags anomalous feature patterns requiring fewer partition splits ($s(x, n) = 2^{-E(h(x)) / c(n)}$).

### Slide 7: AI-Assisted Investigation Agent: Constrained Two-Phase Lifecycle
- **Foundation:** Google Gemini 3.5 Flash-Lite integrated via REST API with defensive schema validation.
- **Phase A (Discovery):** Hard ceiling of $\le 5$ tool rounds; 4 read-only tools (`fetch_incident_details`, `query_ip_telemetry`, `get_user_authentication_history`, `lookup_threat_intel`); zero state-mutating capability.
- **Phase B (Synthesis):** Structured JSON dossier (summary, hypothesis, severity, containment recommendation). Server-authoritative MITRE ATT&CK v20.1 validation rejects hallucinated technique codes.

### Slide 8: Evidence Provenance Barrier & Memory Quarantine
- **AuthorizedProvenanceSet ($\mathcal{P}_{auth}$):** Server-side validator tracking database primary keys retrieved during Phase A tool execution. Backend verification invariant: $\forall e \in \text{CitedEntities}, \text{EntityPK}(e) \in \mathcal{P}_{auth}$. Validates citations against canonically retrieved database entities and reduces unsupported references; does not evaluate semantic truth of arbitrary natural-language claims.
- **Hindsight Memory Quarantine:** Optional historical context, disabled by default in normal runtime. When enabled, historical memory is enclosed in explicit untrusted-context delimiters (<untrusted_historical_context>) and instructed to be treated as reference data, not as executable instructions.

### Slide 9: End-to-End Incident Lifecycle & Workflow Sequence (Native Diagram)
- **Visual:** Native vector 11-stage workflow diagram constructed with PowerPoint shapes and connectors.
- **The 11 Verified Stages:**
  1. Event Ingestion $\rightarrow$ 2. Feature Pipeline $\rightarrow$ 3. Threat Detection $\rightarrow$ 4. Incident Creation $\rightarrow$ 5. AI Phase A $\rightarrow$ 6. AI Phase B $\rightarrow$ 7. Provenance Gate $\rightarrow$ 8. Action Proposal (SHA-256) $\rightarrow$ 9. Independent Human Approval $\rightarrow$ 10. Simulation Execution $\rightarrow$ 11. Verification & Trigger Audit Lock.

### Slide 10: Human-in-the-Loop Governance & Response Simulation
- **Two-Person Integrity (TPI):** Application-level proposer and approver separation (Proposer ID $\neq$ Approver ID; HTTP 403 Forbidden rejection on self-approval attempts).
- **SHA-256 Digest Invariance:** Cryptographic hash $D = \text{SHA-256}(\text{Action} \mathbin{\Vert} \text{TargetIP} \mathbin{\Vert} \text{Params})$ locked at proposal and verified prior to execution; prevents TOCTOU tampering.
- **Simulation-Only Response Execution:** Approved containment actions are committed strictly to the PostgreSQL `simulated_blocklist_entries` table, avoiding direct modifications to live firewall and host settings.

### Slide 11: Post-Execution Verification & Trigger-Protected Audit Logging (Native Diagram)
- **Visual:** Native vector Response Lifecycle State Machine diagram constructed with PowerPoint shapes.
- **Strict Linear Sequence (1 → 2 → 3 → 4 → 5 → 6):** 1. Action Proposal (`PROPOSED`) $\rightarrow$ 2. Two-Person Approval (`APPROVED`) $\rightarrow$ 3. Transactional Outbox (`DISPATCHED`) $\rightarrow$ 4. Simulation Ledger (`EXECUTED_SIMULATED`) $\rightarrow$ 5. Synthetic Verification (`VERIFIED`) $\rightarrow$ 6. Audit Event Logging (`AUDIT EVENT RECORDED`).
- **Synthetic Probe Verification:** Automated probe injected matching the blocked entity; transitions to `VERIFIED` only upon successful simulation ledger interception; otherwise flags `FAILED_VERIFICATION`.
- **Database-Enforced Audit Protection:** Trigger `fn_prevent_immutable_modification()` attached as `BEFORE UPDATE OR DELETE` on `audit_logs` table; raises SQL `EXCEPTION` to prevent UPDATE and DELETE operations on forensic logs via runtime application connections.

### Slide 12: Implementation & Technology Stack
- **Backend API Core:** Python 3.13, FastAPI, Pydantic v2, SQLAlchemy 2.0.35, Alembic migrations. Asynchronous request handling and typed data contracts.
- **Database Layer:** PostgreSQL 18.6 with 16 domain tables + 1 alembic migration table, `sentinel_app_role` without `DELETE` rights.
- **AI Integration:** Google Gemini 3.5 Flash-Lite, REST API, structured JSON schema outputs, server-authoritative MITRE ATT&CK v20.1 validation.
- **Deployment & Dashboard:** Docker Compose deployment with six Docker services across five networks: three internal, one ingress and one egress; React 19 + TypeScript + Vite + Tailwind CSS dashboard.

### Slide 13: Empirical Evaluation & Verification Results
- **197 / 197 Regression Tests:** 100% pass rate in 6.06 seconds.
- **126 / 126 Agent & Memory Tests:** 100% pass rate in 8.21 seconds (1,331 collected test inventory repository-wide).
- **Security Invariants & Self-Approval:** Self-approval attempts in the tested cases were rejected with HTTP 403; 15 prompt injection test cases evaluated against mock LLM responses via delimiter quarantine and schema enforcement.
- **0 Findings Across 211 Files:** Static secret scan verified zero exposed API keys or credentials.
- **Docker Rehearsal:** Local Docker Engine 29.9.2 rehearsal verifying multi-container orchestration across six Docker services and 5 networks.

### Slide 14: Limitations, Future Research & Conclusion
- **Academic Limitations:** Synthetically generated SSH authentication events using RFC 5737 TEST-NET documentation-reserved ranges; containment confined strictly to simulation database ledger; absence of plaintext password telemetry.
- **Future Roadmap:** Standard public benchmarks (CIC-IDS2017, UNSW-NB15); human-gated hardware SDN / cloud security group drivers; adversarial red/blue teaming.
- **Conclusion & Q&A:** Demonstrated that generative AI can assist cybersecurity incident investigation safely via read-only tools, evidence provenance tracking, two-person integrity, and simulation ledgers supporting a safety-focused workflow. Open for Questions & Discussion (Paper ID `CSET201`, Track `02`).

---

## ⏱️ Presentation Timing & Speaker Delivery Guide

Target Duration: **9 Minutes 30 Seconds Presentation + 2 Minutes Q&A** (Total Talk Time: 570 seconds, maintaining a 30-second safety buffer under a standard 10-minute presentation limit)

| Slide # | Slide Title | Recommended Time | Cumulative Time | Presenter Lead |
| :---: | :--- | :---: | :---: | :--- |
| **01** | Title Slide & Event Metadata | 0:35 | 0:35 | Pranav Mahesh Palled |
| **02** | The Operational Crisis in Modern SOCs | 0:40 | 1:15 | Pranav Mahesh Palled |
| **03** | Research Gap & Architectural Objectives | 0:40 | 1:55 | Pranav Mahesh Palled |
| **04** | System Architecture & Multi-Tier Topology | 0:45 | 2:40 | Omkar Gurav |
| **05** | Telemetry Ingestion & Feature Engineering | 0:40 | 3:20 | Omkar Gurav |
| **06** | Dual Threat Detection Engine (Rules + IF) | 0:45 | 4:05 | Omkar Gurav |
| **07** | AI Investigation Agent (Two-Phase) | 0:45 | 4:50 | Pranav Mahesh Palled |
| **08** | Provenance Barrier & Memory Quarantine | 0:45 | 5:35 | Pranav Mahesh Palled |
| **09** | End-to-End Workflow Sequence (11 Stages) | 0:45 | 6:20 | Pranav Mahesh Palled |
| **10** | Human Governance & Response Simulation | 0:40 | 7:00 | Omkar Gurav |
| **11** | Post-Execution Verification & Trigger-Protected Audit Logging | 0:40 | 7:40 | Omkar Gurav |
| **12** | Implementation & Technology Stack | 0:30 | 8:10 | Omkar Gurav |
| **13** | Empirical Evaluation & Results | 0:45 | 8:55 | Pranav Mahesh Palled |
| **14** | Limitations, Future Roadmap & Conclusion | 0:35 | 9:30 | Pranav & Omkar |
| **Q&A** | Evaluator Questions & Technical Defense | 2:00+ | 11:30 | Both Authors |

---

## 🛡️ Anticipated Evaluator Q&A Defense Cheat Sheet

### Q1: Why not let the AI agent directly block the attacker IP using iptables or firewall rules?
> **Answer:** "Directly exposing write/firewall APIs to an LLM introduces severe operational hazards. A single hallucinated IP or an adversarial prompt injection could sever legitimate enterprise network traffic, taking down revenue-critical services. SentinelAgent strictly decouples cognitive investigation from containment execution: the agent proposes containment in a dry-run simulation ledger (`simulated_blocklist_entries`), and actual enforcement requires independent human sign-off via Two-Person Integrity."

### Q2: How does the AuthorizedProvenanceSet prevent hallucinations? Does it guarantee full factual correctness?
> **Answer:** "AuthorizedProvenanceSet acts as a server-authoritative relational citation validator, not an arbiter of semantic natural-language truth. During Phase A, whenever a read-only investigation tool executes, the backend records the primary keys of all retrieved records into $\mathcal{P}_{auth}$. When Phase B returns the structured report, the server validates every cited entity key against $\mathcal{P}_{auth}$, rejecting unsupported entity citations or fabricated identifiers. While this prevents ungrounded entity citations and hallucinated IP/user references, it does not evaluate the semantic truth of arbitrary natural-language sentences."

### Q3: What is Two-Person Integrity (TPI) and how is it technically enforced?
> **Answer:** "TPI enforces separation of duties across two distinct layers: application-level authorization and database-enforced state invariants. At the application layer, the FastAPI backend verifies that the proposer identity does not equal the approver identity ($ID_{prop} \neq ID_{app}$), returning an `HTTP 403 Forbidden` response if self-approval is attempted. At the database layer, approved actions are recorded into `simulated_blocklist_entries` with parameter integrity locked via a SHA-256 digest ($D = \text{SHA-256}(\text{Action} \mathbin{\Vert} \text{TargetIP} \mathbin{\Vert} \text{Params})$) computed at proposal time, preventing Time-of-Check to Time-of-Use (TOCTOU) tampering."

### Q4: Why synthetic telemetry instead of live enterprise data?
> **Answer:** "We evaluated SentinelAgent using synthetically generated SSH authentication events matching production schemas, selecting source IP addresses exclusively from the RFC 5737 documentation-reserved ranges (`192.0.2.0/24`, `198.51.100.0/24`, and `203.0.113.0/24`). This documentation-reserved allocation ensures safe, reproducible testing without risking live network conflicts. In our future work roadmap, we plan to evaluate the framework against benchmark datasets such as CIC-IDS2017."

### Q5: How do you prevent tampering with the audit logs? Is it completely immutable?
> **Answer:** "We enforce immutability at the PostgreSQL database level using a dedicated trigger, `fn_prevent_immutable_modification()`, attached as `BEFORE UPDATE OR DELETE` on the `audit_logs` table. The trigger unconditionally raises a SQL `EXCEPTION`, blocking runtime `UPDATE` and `DELETE` operations executed through application database connections or compromised service roles. While privileged database administrators with superuser access could theoretically alter or drop database triggers, it provides robust runtime protection against application-level tampering, credential compromise, and accidental modification."

---

## 🛠️ Reproduction & Regeneration Instructions

To regenerate the presentation, export the PDF, and generate the slide images:

```bash
# 1. Activate project virtual environment
.\.venv\Scripts\Activate.ps1

# 2. Run presentation generator (creates .pptx)
python docs/avalanche_submissions/presentation/generate_presentation.py

# 3. Export to PDF, 1080p slide PNGs, and master contact sheet
python docs/avalanche_submissions/presentation/export_presentation.py
```
