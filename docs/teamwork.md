# Team Work Breakdown & Ownership Guide — Trail

**Repository:** `yajas360/context-con` (**Trail: Shared-Memory Account Takeover Detector**)  
**Source of Truth for Ownership:** [`.github/CODEOWNERS`](../.github/CODEOWNERS) & [`README.md`](../README.md)

This document clarifies **who builds what**, **how modules connect**, and **what each person needs to deliver** so all three team members can work in parallel without merge conflicts or blocked PRs.

---

## Quick Ownership Matrix

| Team Member | GitHub Handle | Owned Folders (`CODEOWNERS`) | Core Focus |
| :--- | :--- | :--- | :--- |
| **Gopal** | `@gopal45-dev` | `memory/`, `correlator/`, `fraud_ring/` | Dual-datapack shared memory, cross-channel trail scoring, graph community detection & label propagation |
| **Pranjay** | `@PranjaySrivastava` | `agents/login/`, `agents/device/`, `agents/transaction/`, `copilot/` | Login, Device, and Transaction channel agents + Analyst Copilot & confirmation feedback loop |
| **Yajas** | `@yajas360` | `agents/support_reset/`, `agents/step_up/`, `playbooks/`, `simulator/`, `.github/`, `README.md` | Support & Reset agent, Step-up decision agent, playbooks/rules, attack-trail simulator, CI/CD & governance |
| **Shared (`*`)** | All 3 | Root files, `docs/`, and any new shared folders (e.g., API gateway / Web UI) | Shared schemas, FastAPI/Next.js integration, documentation |

---

## 1. Gopal (`@gopal45-dev`) — Shared Memory, Correlator & Fraud Ring Engine

Gopal builds the **central brain and data backbone** that every agent reads from and writes to.

### 1.1 `memory/` — Dual-Datapack Shared Memory
- **What to build:**
  - `raw_signals` datapack: High-volume, short-retention store with a **fixed TTL window** (e.g., 24h) storing **only risk signals** (never normal/benign logins).
  - `confirmed_patterns` datapack: Persistent store written **only when an analyst confirms** a takeover or fraud ring via `copilot/` (supports *"have we seen this before?"* lookups by IP, ASN, device fingerprint, payee, or sequence signature).
  - Clean Python interface (`SharedMemoryStore`) with methods such as:
    - `write_raw_signal(signal)`
    - `query_raw_signals(account_id=..., window_sec=..., channel=...)`
    - `purge_expired()`
    - `write_confirmed_pattern(pattern)`
    - `match_confirmed_patterns(indicators)`
- **Must guarantee:** Unconfirmed suspicion in `raw_signals` must **never** leak into `confirmed_patterns`.

### 1.2 `correlator/` — Cross-Channel Trail Scorer
- **What to build:**
  - Watches/reads risk signals across all 4 channels (`login`, `device`, `support_reset`, `transaction`) in `raw_signals` plus `confirmed_patterns` matches.
  - Computes a combined `trail_score` (`0.00–1.00`) that weights **cross-channel diversity** and **temporal proximity** (catching multi-step probes even when each individual signal is below threshold).
  - Assigns a takeover-stage assessment (`benign`, `recon`, `takeover_in_progress`, `draining_imminent`) and writes assessments back to shared memory for `agents/step_up/`.
  - Supports **rescoring** an account when `fraud_ring/` propagates a confirmed label from a neighbor.

### 1.3 `fraud_ring/` — Graph Clustering & Label Propagation
- **What to build:**
  - Builds an account-linkage graph (e.g., with NetworkX) connecting accounts through **shared device fingerprints, IP addresses, payees, and contact details**.
  - Runs **community detection** (e.g., Louvain / connected-component clustering) to isolate tight fraud-ring clusters from legitimate users.
  - Implements `propagate_confirmed_label(account_id)` so when an analyst confirms one account in a ring, the confirmed label propagates to its graph neighbors and triggers `correlator/` rescoring.

### Gopal's Deliverables per Folder
- Code + `pyproject.toml` or `requirements.txt` + `test_*.py` unit tests in `memory/`, `correlator/`, and `fraud_ring/`.
- API data/service functions for `/api/memory/raw-signals`, `/api/memory/confirmed-patterns`, `/api/fraud-rings`, and `/api/accounts/{id}/trail`.

---

## 2. Pranjay (`@PranjaySrivastava`) — Core Channel Agents & Analyst Copilot

Pranjay builds **3 of the 4 channel detection agents** plus the **human-in-the-loop Analyst Copilot** that closes the feedback loop.

### 2.1 `agents/login/` — Login Agent
- **Watches:** Credential attempts, failure bursts, and IP / ASN changes.
- **Reads from memory:** Device history (per-account) and `confirmed_patterns` (known attacker IPs/ASNs/signatures).
- **Writes to `raw_signals`:** Only login risk signals (e.g., `credential_burst`, `ip_asn_change`, `known_attacker_match`) with severity, entities (`ip`, `asn`, `device_fingerprint`), and evidence (`failed_attempts`, `window_sec`).

### 2.2 `agents/device/` — Device Agent
- **Watches:** New device fingerprints and device reuse across multiple accounts.
- **Reads from memory:** Per-account device history (and known compromised device fingerprints in `confirmed_patterns`).
- **Writes to `raw_signals`:** Device-to-account links and device anomaly signals (`new_device_fingerprint`, `device_reuse_across_accounts`), ensuring `device_fingerprint` is populated for `fraud_ring/` graph linking.

### 2.3 `agents/transaction/` — Transaction Agent
- **Watches:** Small test payments (micro-probes), payee additions/changes, and payment velocity spikes.
- **Reads from memory:** The account's existing cross-channel risk trail (recent login, device, and reset signals).
- **Writes to `raw_signals`:** Payment anomaly signals (`small_test_payment`, `payee_change`, `velocity_spike`) with `payee_id` populated for `fraud_ring/` linkage.

### 2.4 `copilot/` — Analyst Copilot
- **Watches:** Decision traces emitted by `agents/step_up/` and `correlator/`.
- **Reads from memory:** Decision traces, `playbooks/` rules/reason templates, and `confirmed_patterns`.
- **Writes & actions:**
  - Produces a concise, human-readable investigation brief explaining what happened across channels and which playbook rules matched.
  - Records **analyst notes** on confirmed cases.
  - **Confirm action (`POST /api/copilot/{account_id}/confirm`):** Writes the verified signature into `confirmed_patterns` (the **only** component allowed to write there) and triggers `fraud_ring/` neighbor propagation + rescoring.
  - **Dismiss / False Positive action (`POST /api/copilot/{account_id}/dismiss`):** Closes the case **without** writing to `confirmed_patterns`.

### Pranjay's Deliverables per Folder
- Code + `pyproject.toml` or `requirements.txt` + `test_*.py` unit tests in `agents/login/`, `agents/device/`, `agents/transaction/`, and `copilot/`.
- Tests verifying each agent emits risk signals only on anomalies (never benign noise) and Copilot never writes unconfirmed alerts to `confirmed_patterns`.

---

## 3. Yajas (`@yajas360`) — Support/Reset, Step-Up, Playbooks, Simulator & CI/CD

Yajas builds the **account-recovery sensor**, the **policy-driven response engine**, the **demo/test simulator**, and owns **repo DevOps**.

### 3.1 `agents/support_reset/` — Support & Reset Agent
- **Watches:** Password-reset requests and contact-detail changes (email/phone).
- **Reads from memory:** Recent login and device signals for the account (e.g., reset right after an unfamiliar IP or new device elevates severity).
- **Writes to `raw_signals`:** Reset and contact-change risk events (`password_reset`, `contact_detail_change`) with `contact_hash` / metadata for `fraud_ring/` linking.

### 3.2 `playbooks/` — Playbooks, Thresholds & Auditable Templates
- **What to build:**
  - Configurable YAML rule definitions (`PB-ATO-001`, etc.) mapping Correlator stage, `trail_score`, channel count, and ring membership to actions (`allow`, `challenge`, `block`).
  - Auditable, regulator-friendly reason templates parameterized by contributing signals, entities, and rule IDs.
  - Loader/validator used by both `agents/step_up/` and `copilot/`, plus rule list/update helpers (`/api/playbooks`).

### 3.3 `agents/step_up/` — Step-Up Decision Agent
- **Watches:** Correlator output (`takeover-stage` assessments).
- **Reads from memory:** `playbooks/` rules and reason templates.
- **Writes to memory:** Auditable decisions (`allow` / `challenge` / `block`) with `playbook_rule_id`, contributing `signal_id`s, and rendered human-readable reason string.

### 3.4 `simulator/` — Attack-Trail Simulator
- **What to build:**
  - End-to-end event sequences and JSON/YAML fixtures covering at least:
    1. **Classic 4-Stage ATO:** Credential burst → New device → Password reset → Small test payment → Drain attempt.
    2. **Coordinated Fraud Ring:** Multiple accounts sharing device fingerprints, IPs, payees, or contact details.
    3. **Benign User Control Case:** Legitimate travel IP / single password reset (verifies low false-positive rate).
  - Runner (`POST /api/simulator/run`) supporting instant or stepped event replay for demos and integration tests.

### 3.5 `.github/` & `README.md` — CI/CD, Governance & Repo Ops
- **Remaining DevOps tasks:**
  - Merge `origin/feat/ci-quality-security-checks` into `main` (adds Trivy, Bandit, Ruff formatting, `gofmt`, outdated-branch checks, PR summaries).
  - Confirm [`.github/scripts/setup-github-protection.ps1`](../.github/scripts/setup-github-protection.ps1) has been run so `CODEOWNERS` and required checks are enforced.
  - Optionally add CodeQL (`.github/workflows/codeql.yml`), `.github/ISSUE_TEMPLATE/`, `LICENSE`, and expand `README.md` with quickstart instructions once code is runnable.

### Yajas's Deliverables per Folder
- Code + `pyproject.toml` or `requirements.txt` + `test_*.py` unit tests in `agents/support_reset/`, `agents/step_up/`, `playbooks/`, and `simulator/`.

---

## 4. Shared / Cross-Team Responsibilities (Coordinate Together)

These items span all three owners (`*` in `CODEOWNERS`) and should be agreed on before coding starts:

1. **Shared Data Schemas (Day 1 Contract):**
   - Lock the exact Python/Pydantic field names for `ChannelEvent`, `RiskSignal`, `ConfirmedPattern`, `CorrelatorAssessment`, `StepUpDecision`, and `FraudRingGraph` (see [docs/TRD.md](TRD.md#L3-core-data-contracts-shared-memory-schemas)) so Gopal, Pranjay, and Yajas don't drift on field names.
2. **Backend API Gateway & WebSocket Stream:**
   - Decide where the FastAPI entrypoint (`api/` or `app.py`) lives and assign a primary owner (connects `simulator/` → 4 channel agents → `memory/` → `correlator/` → `fraud_ring/` → `agents/step_up/` → `copilot/`).
3. **Frontend Web Console (`frontend/` or `web/`):**
   - Decide who builds the Next.js Analyst Console described in [docs/UI_UX_DESIGN_BRIEF.md](UI_UX_DESIGN_BRIEF.md) and [docs/APP_FLOW.md](APP_FLOW.md) (Threat Overview, Trail Investigator + Copilot Drawer, Fraud Ring Graph, Shared Memory Inspector, Playbooks Studio, Simulator), and add that folder to `.github/CODEOWNERS`.

---

## 5. Complete Step-by-Step Build Process (In Dependency Order)

Follow these **8 sequential stages** in order. Each stage ends with a **Merge Gate** so downstream modules always build against real, tested interfaces on `main`.

```text
Stage 0 (Repo & CI Sync)
   └──► Stage 1 (Shared Schemas + Dual-Datapack Memory + Playbook YAML)  [BLOCKS EVERYTHING ELSE]
           └──► Stage 2 (4 Channel Agents in Parallel + Simulator Fixtures)
                   └──► Stage 3 (Correlator Scoring Engine)
                           └──► Stage 4 (Step-Up Decision Agent)
                                   └──► Stage 5 (Fraud Ring Graph & Neighbor Propagation)
                                           └──► Stage 6 (Analyst Copilot & Confirmation Loop)
                                                   └──► Stage 7 (FastAPI Gateway, Web UI & E2E Demo)
```

---

### Stage 0 — Repo Setup, Branch Sync & Ownership Alignment *(All 3 — Do First)*
1. **Yajas (`@yajas360`):** Merge `origin/feat/ci-quality-security-checks` → `main` on `yajas360/context-con` and confirm branch protection is active.
2. **All 3:** Sync local `main` (`git pull upstream main`), confirm ownership of any new folders you plan to create (e.g., `api/` and `frontend/`) in `.github/CODEOWNERS`.
3. **Output:** Clean `main` with full CI/CD + `CODEOWNERS` ready before any code PR is opened.

---

### Stage 1 — Shared Contracts, Dual-Datapack Memory & Playbooks *(Foundation Gate)*
> **Why first:** Every agent depends on `memory/`'s interface and shared data models; `step_up` and `copilot` depend on `playbooks/` rules.

- **Gopal (`@gopal45-dev`) — `memory/`:**
  1. Define the shared Pydantic v2 schemas (`ChannelEvent`, `RiskSignal`, `ConfirmedPattern`, `CorrelatorAssessment`, `StepUpDecision`) matching [docs/TRD.md](TRD.md#L3-core-data-contracts-shared-memory-schemas).
  2. Implement `SharedMemoryStore` with strict separation between `raw_signals` (fixed TTL window, risk signals only) and `confirmed_patterns` (persistent, explicit analyst-confirmation writes only).
  3. Add unit tests proving expired `raw_signals` purge properly and unconfirmed signals never enter `confirmed_patterns`.
- **Yajas (`@yajas360`) — `playbooks/`:**
  1. Create the YAML rule files (thresholds, channel-count conditions, `allow` / `challenge` / `block` actions, and auditable reason templates).
  2. Implement the playbook loader/evaluator helper + unit tests.
- **Pranjay (`@PranjaySrivastava`) — Agent Base Interface & Fixtures Prep:**
  1. Review and sign off on Gopal's `ChannelEvent` / `RiskSignal` / `SharedMemoryStore` interface so all 4 agents share one contract.
  2. Draft test event payloads for Login, Device, and Transaction scenarios.
- **Merge Gate 1:** Merge `memory/` and `playbooks/` PRs into `main`. Everyone pulls `upstream/main`.

---

### Stage 2 — Channel Detection Agents & Simulator Fixtures *(Parallel Work)*
> **Why now:** With `memory/` merged on `main`, all 4 channel agents can be built completely in parallel without blocking each other.

- **Pranjay (`@PranjaySrivastava`):**
  1. Implement **`agents/login/`** (watches credential attempts, failure bursts, IP/ASN changes; reads device history & `confirmed_patterns`; writes login risk signals to `raw_signals`).
  2. Implement **`agents/device/`** (watches new fingerprints & cross-account reuse; reads per-account device history; writes device-to-account links to `raw_signals`).
  3. Implement **`agents/transaction/`** (watches small test payments, payee changes, velocity; reads account risk trail; writes payment anomalies to `raw_signals`).
- **Yajas (`@yajas360`):**
  1. Implement **`agents/support_reset/`** (watches password-reset requests & contact changes; reads recent login/device signals; writes reset/contact events to `raw_signals`).
  2. Create **`simulator/`** raw event sequences (`ato_classic`, `fraud_ring_cluster`, `benign_traveler`) matching Stage 1's `ChannelEvent` schema.
- **Gopal (`@gopal45-dev`):**
  - Begin drafting `correlator/` scoring logic against mocked `raw_signals` while Stage 2 agents are in PR.
- **Merge Gate 2:** Merge all 4 channel agents (`login`, `device`, `transaction`, `support_reset`) + `simulator/` fixtures into `main`.

---

### Stage 3 — Cross-Channel Correlator *(Gopal)*
> **Why now:** All 4 channel agents now write real `RiskSignal` records into `raw_signals`, so the Correlator can score real multi-channel trails.

- **Gopal (`@gopal45-dev`) — `correlator/`:**
  1. Read all channel signals per account from `raw_signals` + *"have we seen this before?"* hits from `confirmed_patterns`.
  2. Compute `trail_score` (`0.00–1.00`), cross-channel weighting, and `stage` (`benign`, `recon`, `takeover_in_progress`, `draining_imminent`).
  3. Write `CorrelatorAssessment` records back to shared memory and expose a `rescore_account(account_id)` method.
  4. Test against `simulator/` sequences to verify multi-step ATO crosses the risk threshold while `benign_traveler` stays low.
- **Merge Gate 3:** Merge `correlator/` into `main`.

---

### Stage 4 — Step-Up Decision Agent *(Yajas)*
> **Why now:** Step-up watches `correlator/` assessments and reads `playbooks/` rules—both are now on `main`.

- **Yajas (`@yajas360`) — `agents/step_up/`:**
  1. Consume `CorrelatorAssessment` output from memory.
  2. Match against `playbooks/` rules and render deterministic, regulator-ready reasons citing exact signals and rule IDs.
  3. Write `StepUpDecision` (`allow` / `challenge` / `block` + reason trace) to memory.
  4. Add unit tests verifying 100% of `challenge`/`block` decisions include a `playbook_rule_id` and non-empty reason.
- **Merge Gate 4:** Merge `agents/step_up/` into `main`.

---

### Stage 5 — Fraud Ring Graph & Label Propagation *(Gopal)*
> **Why now:** `device`, `login`, `transaction`, and `support_reset` now populate shared `device_fingerprint`, `ip`, `payee_id`, and `contact_hash` entities in `raw_signals`, and `correlator/` supports `rescore_account()`.

- **Gopal (`@gopal45-dev`) — `fraud_ring/`:**
  1. Build the account-entity graph from shared device fingerprints, IPs, payees, and contact details.
  2. Run community detection to group tight clusters into Fraud Rings.
  3. Implement `propagate_confirmed_label(account_id)` to mark graph neighbors and invoke `correlator.rescore_account()` on affected neighbors.
  4. Test with the `fraud_ring_cluster` simulator fixture.
- **Merge Gate 5:** Merge `fraud_ring/` into `main`.

---

### Stage 6 — Analyst Copilot & Confirmation Feedback Loop *(Pranjay)*
> **Why now:** Decision traces (`step_up`), `playbooks/`, `confirmed_patterns` (`memory/`), and `propagate_confirmed_label()` (`fraud_ring/`) are all live on `main`.

- **Pranjay (`@PranjaySrivastava`) — `copilot/`:**
  1. Watch `StepUpDecision` traces and read `playbooks/` + `confirmed_patterns` to generate an explainable case summary.
  2. Implement `confirm_case(account_id, pattern_type, notes)`:
     - Records analyst notes.
     - Writes verified indicators to `confirmed_patterns`.
     - Calls `fraud_ring.propagate_confirmed_label(account_id)` to rescore linked neighbors.
  3. Implement `dismiss_case(account_id, notes)` so false positives close cleanly **without** polluting `confirmed_patterns`.
  4. Add end-to-end tests proving a confirmed account boosts subsequent logins from the same attacker IP/device and rescores ring neighbors.
- **Merge Gate 6:** Merge `copilot/` into `main`.

---

### Stage 7 — API Gateway, Web Console & End-to-End Demo *(All 3 Together)*
> **Why last:** Once the full Python detection pipeline passes end to end, wiring the HTTP/WebSocket API and UI is fast and clean.

1. **API Layer (FastAPI + WebSocket `/ws/stream`):**
   - Wire all endpoints listed in [docs/TRD.md](TRD.md#L118-L135) (`/api/events/ingest`, `/api/accounts`, `/api/accounts/{id}/trail`, `/api/memory/*`, `/api/fraud-rings`, `/api/copilot/*`, `/api/playbooks`, `/api/simulator/run`).
2. **Next.js Analyst Console (`frontend/`):**
   - Build the 6 views specified in [docs/UI_UX_DESIGN_BRIEF.md](UI_UX_DESIGN_BRIEF.md) and [docs/APP_FLOW.md](APP_FLOW.md):
     - **Pranjay:** Trail Investigator (`/accounts/[accountId]`), Analyst Copilot Confirmation Drawer, Threat Overview (`/overview`).
     - **Gopal:** Fraud Ring Graph Explorer (`/fraud-rings`) & Shared Memory Inspector (`/memory`).
     - **Yajas:** Playbooks & Rules Studio (`/playbooks`) & Attack Simulator (`/simulator`).
3. **Final E2E Verification & Demo Rehearsal:**
   - Run full `simulator/` scenarios from the UI: watch `Event → Agents → Raw Signals → Correlator → Step-Up → Fraud Ring → Copilot Confirm → Neighbor Rescore` live.
   - Verify `Automated Error Tester` and `CI Pipeline` are 100% green on `main`.

---

### Summary Timeline Matrix

| Stage | Primary Owner(s) | Unblocks |
| :--- | :--- | :--- |
| **0. Repo & CI Sync** | `@yajas360` + All | Safe PR/CI workflow |
| **1. Schemas, `memory/`, `playbooks/`** | `@gopal45-dev`, `@yajas360` | All 4 agents & simulator |
| **2. 4 Channel Agents + `simulator/`** | `@PranjaySrivastava`, `@yajas360` | `correlator/` & `fraud_ring/` |
| **3. `correlator/`** | `@gopal45-dev` | `agents/step_up/` |
| **4. `agents/step_up/`** | `@yajas360` | `copilot/` |
| **5. `fraud_ring/`** | `@gopal45-dev` | `copilot/` ring propagation |
| **6. `copilot/`** | `@PranjaySrivastava` | Full closed-loop pipeline |
| **7. FastAPI + Next.js UI + Demo** | All 3 | Final hackathon presentation |

---

## 6. Git & CI Rules Every Team Member Must Follow

1. **Never push directly to `main`** — create a feature branch (`feat/<module>-<short-name>`), push to your branch/fork, and open a PR targeting `yajas360/context-con:main`.
2. **Keep PRs scoped to your own `CODEOWNERS` folders** whenever possible so reviews stay fast.
3. **Every Python folder needs `requirements.txt` or `pyproject.toml`** so [`.github/scripts/discover_projects.py`](../.github/scripts/discover_projects.py) auto-discovers it in CI.
4. **Run local checks before pushing:**
   ```powershell
   python .github/scripts/error_tester.py
   ruff check .
   pytest
   ```
