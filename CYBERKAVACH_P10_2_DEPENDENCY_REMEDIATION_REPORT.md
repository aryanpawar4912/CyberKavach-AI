# CyberKavach AI — P10.2 Targeted Dependency Remediation & Final Reconciliation Report

**Project:** `D:\Development\CyberKavachAI`  
**Branch:** `feature/synopsis-alignment`  
**HEAD:** `eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb`  
**Baseline Tag:** `v1.0.0-academic-demo` (`eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb`)  
**Date:** 2026-12-06  
**Final Decision:** **CLOSED**

---

## 1. Preservation Baseline

Recorded before any P10.2 modifications:

| Check | Baseline Value |
| :--- | :--- |
| Git Branch | `feature/synopsis-alignment` |
| Git HEAD | `eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb` |
| Baseline Tag `v1.0.0-academic-demo` | `eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb` |
| Pinned RF v2 Artifact | `phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib` |
| Pinned RF v2 SHA-256 | `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` |
| SQLite `PRAGMA integrity_check` | `ok` (`backend/db.sqlite3`) |
| SQLite Counts | `auth_user: 5`, `datasets_dataset: 18`, `machine_learning_trainedmodel: 3`, `detection_detectionrecord: 1367`, `alerts_securityalert: 34`, `incidents_incident: 9`, `audit_auditlog: 169` |
| Pre-Remediation `frontend/package.json` | `"overrides": { "cross-spawn": "7.1.0", "three-mesh-bvh": "0.9.18" }` |
| Pre-Remediation Python Versions | `pip==25.3`, `pillow==12.3.0`, `setuptools==82.0.1` (`pip list` count: `100`) |

---

## 2. Frontend `npm` Override and Complete Audit Results

- Updated [package.json](file:///D:/Development/CyberKavachAI/frontend/package.json) `overrides.cross-spawn` from `"7.1.0"` to `"7.1.1"` and regenerated [package-lock.json](file:///D:/Development/CyberKavachAI/frontend/package-lock.json) via `npm --prefix frontend install` (`changed 1 package, and audited 276 packages in 6s, found 0 vulnerabilities`).
- **`npm --prefix frontend ls cross-spawn --all`:**
  ```text
  frontend@0.0.0 D:\Development\CyberKavachAI\frontend
  `-- @react-three/drei@9.122.0
    `-- cross-env@7.0.3
      `-- cross-spawn@7.1.1 overridden
  ```
- **`npm --prefix frontend audit --json`:**
  - `vulnerabilities`: `info: 0`, `low: 0`, `moderate: 0`, `high: 0`, `critical: 0`, `total: 0`
  - `dependencies`: `prod: 248`, `dev: 52`, `optional: 69`, `peer: 17`, `peerOptional: 0`, `total: 339`
  - All three previously identified `cross-spawn` advisories (`GHSA-ghv9-86vm-4v8m`, `GHSA-m6qr-m48x-3xhh`, `GHSA-w3gc-668g-rf8f`) are resolved, with zero new advisories.
- **`npm --prefix frontend run lint` (`oxlint`):** Exited `0` (warnings only, zero errors).
- **`npm --prefix frontend run build` (`vite build`):** Exited `0`, `✓ built in 6.91s`.

---

## 3. Python Dependency Changes

- **Direct vs. Transitive Usage:** Searched all `.py` files under `backend/` (excluding `venv`) for `PIL`, `Pillow`, `setuptools`, and `pkg_resources` (`0` direct imports found; `pip show pillow setuptools` showed `Required-by:` empty in runtime metadata). Both `pillow` and `setuptools` are pinned in [requirements.txt](file:///D:/Development/CyberKavachAI/backend/requirements.txt).
- **Manifest Updates ([requirements.txt](file:///D:/Development/CyberKavachAI/backend/requirements.txt)):**
  - `pillow==12.3.0` → `pillow==13.0.0` (line 37)
  - `setuptools==82.0.1` → `setuptools==84.2.1` (line 83)
  - `pip` was **not** added to `requirements.txt`.
- **Environment Update (`backend\venv\Scripts\python.exe -m pip install --upgrade "pip>=26.2.0" "Pillow==13.0.0" "setuptools==84.2.1"`):**
  - Installed into `D:\Development\CyberKavachAI\backend\venv\Lib\site-packages`:
    - `pip==26.3` (replaces `pip==25.3` inside `backend\venv`)
    - `pillow==13.0.0` (shadows user-site `12.3.0` on `sys.path`)
    - `setuptools==84.2.1` (shadows user-site `82.0.1` on `sys.path`)
  - `backend\venv\Scripts\python.exe -m pip check`: `No broken requirements found.`

---

## 4. Installed Package Inventory and Audit Coverage Reconciliation

P10.1 reported `42` packages audited by `pip-audit --path "backend\venv\Lib\site-packages"` versus `100` distributions in `pip list`. Investigation of `sys.path` and `pip list -v` resolved this completely:

- **Before P10.2 upgrades:**
  - `D:\Development\CyberKavachAI\backend\venv\Lib\site-packages`: `42` distributions
  - `<USER_HOME>\AppData\Roaming\Python\Python314\site-packages` (inherited via `sys.path`): `58` distributions
  - Total active distributions in `pip list`: `42 + 58 = 100` (`99` in `requirements.txt` + `pip`).
- **After P10.2 upgrades:**
  - Installing `Pillow==13.0.0` and `setuptools==84.2.1` into `backend\venv\Lib\site-packages` moved those 2 active resolutions into the venv site-packages (`42 + 2 = 44`), while `pip list --format=json` continues to report `100` active distributions (`pip-26.3`, `pillow-13.0.0`, `setuptools-84.2.1`).

---

## 5. Python Vulnerability Findings After Remediation

Executed using the isolated `%TEMP%\ck_pip_audit_scanner\Scripts\pip-audit.exe` (`pip-audit 2.10.1`) without installing it into `backend\venv`:

| Audit Target | Command / Scope | Audited | Skipped / Unresolved | Vulnerabilities |
| :--- | :--- | :---: | :---: | :---: |
| Updated `backend\requirements.txt` | `pip-audit -r backend\requirements.txt --no-deps --disable-pip --format json` | `99` | `0` | `0` (`No known vulnerabilities found`) |
| Venv `site-packages` | `pip-audit --path D:\Development\CyberKavachAI\backend\venv\Lib\site-packages --format json --strict` | `44` | `0` | `0` (`No known vulnerabilities found`) |
| Full active `backend\venv` inventory | `pip list --format=freeze` → `pip-audit -r ... --no-deps --disable-pip --format json` | `100` | `0` | `0` (`No known vulnerabilities found`) |

---

## 6. Django and Backend Regression Results

Executed after all Python and frontend dependency updates:

- **`backend\venv\Scripts\python.exe backend\manage.py check`:** `System check identified no issues (0 silenced).`
- **`backend\venv\Scripts\python.exe backend\manage.py makemigrations --check --dry-run`:** `No changes detected`
- **`backend\venv\Scripts\python.exe backend\manage.py test detection.tests network.tests machine_learning.tests alerts.tests tests --verbosity=1`:**
  - **Executed:** `696`
  - **Passed:** `696`
  - **Failed:** `0`
  - **Errored:** `0`
  - **Skipped:** `0`
  - **Duration:** `469.526s` (`OK`)

---

## 7. Database Record-Count Reconciliation

Reconciled `machine_learning_trainedmodel` (`1` in P8 → `3` in P10.1/P10.2) and `audit_auditlog` (`164` in P8 → `169` in P10.1/P10.2):

### 7.1 `machine_learning_trainedmodel` (3 rows)

| ID | Model Name | Model Version | Lifecycle State | Artifact Path | SHA-256 | Trained At (UTC) | Origin |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `1` | `random_forest` | `""` | `EVALUATED` | `backend\trained_models\random_forest_1.joblib` | `""` | `2026-11-16 12:28:31.412910` | Pre-P8 baseline |
| `2` | `decision_tree` | `decision_tree-90393a4f514d` | `EVALUATED` | `backend\trained_models\decision_tree-90393a4f514d_18.joblib` | `a8fea8860da53f1fccc34f00a3ca7417d2a9328b023e3bd08206dff19a9d300a` | `2026-12-04 09:17:53.626022` | P9 Governance & Explainability browser verification |
| `3` | `decision_tree` | `decision_tree-526c811dacc5` | `EVALUATED` | `backend\trained_models\decision_tree-526c811dacc5_18.joblib` | `23691cd315329d7f3e2230d2372c669d07c6f03d51d57f744b0b51f5f3272caf` | `2026-12-04 09:17:58.747043` | P9 Governance & Explainability browser verification |

### 7.2 `audit_auditlog` (5 new rows: IDs `165`–`169`)

| ID | Actor | Action | Object ID | Outcome | Timestamp (UTC) | Origin |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| `165` | `admin` | `User logged in` | `User-1` | `success` | `2026-12-04 09:17:11.454693` | P9 Governance & Explainability browser verification |
| `166` | `admin` | `Trained decision_tree model` | `Model-2` | `success` | `2026-12-04 09:17:53.630682` | P9 browser verification (`TrainedModel id=2`) |
| `167` | `admin` | `Trained decision_tree model` | `Model-3` | `success` | `2026-12-04 09:17:58.753232` | P9 browser verification (`TrainedModel id=3`) |
| `168` | `admin` | `User logged in` | `User-1` | `success` | `2026-12-04 09:38:57.738745` | P10 Minimal Browser Smoke verification |
| `169` | `admin` | `User logged in` | `User-1` | `success` | `2026-12-04 10:38:50.157691` | Post-P10 admin login |

### 7.3 Authoritative Live Deployment Resolution

- `machine_learning_modeldeploymenttarget`: `0` rows
- `machine_learning_modeldeploymenthistory`: `0` rows
- `InferenceService.get_instance()` resolves `artifact_path` to `D:\Development\CyberKavachAI\phase5_evaluation_workspace\models\random_forest_v2_validated_bb006b727697.joblib` with `expected_sha256 = bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7`.

---

## 8. Actual Mermaid Document Verification

Inspected [CYBERKAVACH_ARCHITECTURE.md](file:///D:/Development/CyberKavachAI/docs/academic_demo/CYBERKAVACH_ARCHITECTURE.md) directly (lines 1–52):

- Lines 5–38 contain a complete, valid fenced `mermaid` `flowchart TB` diagram (no placeholder text present) covering the React 18 + Vite 8 frontend, Django 5.2 + DRF REST API and RBAC, Dataset Adapters and Supervised `InferenceService`, Detection/SHAP/Alert/Incident workflow, Live-Capture Pipeline (`Preflight Verified; Native Reception Requires Elevated Privileges`), P5 Model Governance, P3 Anomaly Lab (`Experimental Offline Only`), P6 Threat Response (`SIMULATED ONLY — synthetic_lab, LabPolicySimulator; No Real Firewall`), and P7 Audit/Privacy/Backup/Retention controls. No changes were needed.

---

## 9. Remaining Dependency Risks

- **User-site shadowed packages outside `backend\venv`:** During the `pip install --upgrade` step, `pip` noted that `setuptools 82.0.1` and `pillow 12.3.0` remain present in the user-level directory `<USER_HOME>\AppData\Roaming\Python\Python314\site-packages` (outside `D:\Development\CyberKavachAI\backend\venv`) and were not uninstalled. Because `backend\venv\Lib\site-packages` precedes user-site on `sys.path`, all CyberKavach AI processes using `backend\venv\Scripts\python.exe` resolve `pillow==13.0.0` and `setuptools==84.2.1`. However, any unrelated Python script invoked with global Python outside `backend\venv` would still see those user-site copies unless upgraded or removed at the user-site level.

---

## 10. Final Git, Database, and Random Forest SHA-256 Checks

| Check | Final Verified State |
| :--- | :--- |
| Git Branch | `feature/synopsis-alignment` (no commits, no pushes) |
| Git HEAD | `eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb` |
| Release Tag `v1.0.0-academic-demo` | `eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb` (unchanged) |
| Pinned RF v2 SHA-256 | `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` |
| SQLite `PRAGMA integrity_check` | `ok` |
| SQLite Final Counts | `auth_user: 5`, `datasets_dataset: 18`, `machine_learning_trainedmodel: 3`, `detection_detectionrecord: 1367`, `alerts_securityalert: 34`, `incidents_incident: 9`, `audit_auditlog: 169`, `machine_learning_modeldeploymenttarget: 0`, `machine_learning_modeldeploymenthistory: 0` |
