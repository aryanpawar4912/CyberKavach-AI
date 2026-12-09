# CyberKavach AI — Final Architecture Diagram Review

**Project:** `D:\Development\CyberKavachAI`  
**Branch:** `feature/synopsis-alignment` (no commits, no pushes)  
**Date:** 2026-12-06  
**Target Document:** [CYBERKAVACH_ARCHITECTURE.md](file:///D:/Development/CyberKavachAI/docs/academic_demo/CYBERKAVACH_ARCHITECTURE.md)  
**Rendered Screenshot:** [CYBERKAVACH_ARCHITECTURE_DIAGRAM.png](file:///D:/Development/CyberKavachAI/docs/academic_demo/CYBERKAVACH_ARCHITECTURE_DIAGRAM.png)

---

## 1. Code-Verified Execution Routes

Before updating the Mermaid diagram, the actual Python implementation was inspected:

1. **Batch Dataset Path** ([datasets/views.py](file:///D:/Development/CyberKavachAI/backend/datasets/views.py), [detection/views.py](file:///D:/Development/CyberKavachAI/backend/detection/views.py)):
   - `Dataset Upload` → `validate_and_adapt_dataset()` (`CICIDS2017`, `NSL-KDD`, `UNSW-NB15` adapters + schema validation) → `InferenceService.get_instance()` → `DetectionRecord` + `TreeExplainer` SHAP Explainability → `SecurityAlert` + `CorrelationEvidenceRecord` → `Incident` & Triage Workflow.
2. **Live Capture Path** ([live_capture_coordinator.py](file:///D:/Development/CyberKavachAI/backend/network/live_capture_coordinator.py), [live_worker.py](file:///D:/Development/CyberKavachAI/backend/machine_learning/live_worker.py), [inference_service.py](file:///D:/Development/CyberKavachAI/backend/machine_learning/inference_service.py)):
   - **Packet Source 1 — Native Npcap (`native_npcap`):** `PacketCaptureEngine` (Scapy/Npcap; installed and preflight verified, native packet reception unverified) → `FlowTable`.
   - **Packet Source 2 — Synthetic Lab (`synthetic_lab`):** `LiveCaptureCoordinator.inject_synthetic_packets()` (tested synthetic input; bypasses `PacketCaptureEngine`) → `FlowTable`.
   - Live capture does **not** pass through Dataset Adapters. Instead: `FlowTable` → `FeatureExtractor` (8 CICIDS2017 features) → bounded `InferenceQueue` → `LiveInferenceWorker` (uses `InferenceService.create_session_snapshot()`, falling back to `InferenceService.get_instance()`) → shared `Supervised InferenceService` → `LiveDetection` (non-benign flows).

---

## 2. Exact Changes Made to `docs/academic_demo/CYBERKAVACH_ARCHITECTURE.md`

1. **Separated Input Pipelines (`Batch Dataset Path` vs. `Live Capture Path`):**
   - Explicitly modeled `Dataset Upload → Dataset Adapters (CICIDS2017, NSL-KDD, UNSW-NB15) → Schema Validation → Supervised InferenceService`.
   - Explicitly modeled `Live Capture Path` feeding `FlowTable → FeatureExtractor → Bounded InferenceQueue → LiveInferenceWorker → Supervised InferenceService` without passing through Dataset Adapters.
2. **Separated Packet Sources:**
   - Represented `Native Npcap Source (Preflight Verified; Reception Unverified) → PacketCaptureEngine (Scapy / Npcap) → FlowTable` separately from `Synthetic Lab Injection (Tested Synthetic Input; synthetic_lab Mode) → FlowTable`.
3. **Separated Shared Inference & Output Paths:**
   - Both pipelines converge on `Supervised InferenceService (Pinned CICIDS2017 RF v2 Baseline; SHA-256 + Path Guard)` and diverge cleanly into `Batch` (`DetectionRecord & SHAP TreeExplainer → SecurityAlert & CorrelationEvidenceRecord → Incident & Triage Workflow`) and `Live` (`LiveDetection (Non-Benign Flows)`).
4. **Improved Layout & A4 Landscape Readability:**
   - Reorganized into 5 balanced subgraphs (`Frontend & REST API`, `Batch Dataset Path`, `Live Capture Path`, `Shared Supervised Inference & Detection Outputs`, and `Governance, Experimental, Simulation & P7 Security`) with multi-line node labels and no nested wrapper bloat.
5. **Preserved All Scope & Safety Disclaimers:**
   - P5 Model Governance (`No Auto-Activation; Offline Comparative Models Separate`), P3 Anomaly Lab (`Experimental Offline Only`), P6 Threat Response (`SIMULATED ONLY — synthetic_lab, LabPolicySimulator; No Real Firewall`), and P7 Security & Hardening (`AuditLog, RedactingFormatter, SQLite/PG Backup & Retention Dry-Run`).

---

## 3. Rendering Verification & Restrictions Check

- **Mermaid Render Verification:** Rendered via Mermaid v11 in Chromium (`http://127.0.0.1:8765/arch_render.html`, `1440×1100` viewport):
  - `<svg>` rendered with `hasSyntaxError: false` and `0` console errors (`viewBox: 0 0 2388.9814453125 1917`).
  - All 5 subgraphs, 27 `.nodeLabel` elements (`emptyOrZeroCount: 0`, `outOfBoundsCount: 0`), and 6 `.edgeLabel` elements rendered cleanly and legibly.
  - Saved screenshot to [CYBERKAVACH_ARCHITECTURE_DIAGRAM.png](file:///D:/Development/CyberKavachAI/docs/academic_demo/CYBERKAVACH_ARCHITECTURE_DIAGRAM.png).
- **Restrictions Preserved:** Documentation-only changes (`docs/academic_demo/CYBERKAVACH_ARCHITECTURE.md`, `docs/academic_demo/CYBERKAVACH_ARCHITECTURE_DIAGRAM.png`, and `CYBERKAVACH_FINAL_ARCHITECTURE_REVIEW.md`); no application source code, dependencies, database, model artifacts, Git branch, commits, or tags were modified.
