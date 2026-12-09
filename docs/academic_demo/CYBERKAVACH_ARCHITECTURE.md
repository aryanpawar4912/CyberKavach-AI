# CyberKavach AI — Implemented System Architecture

## 1. End-to-End Architecture & Live Capture Pipeline

```mermaid
flowchart TB
    subgraph Pres["Frontend & REST API"]
        direction LR
        FE["React 18 + Vite 8 Frontend<br/>(Standard User, Investigator, Admin)"] -->|"/api/v1/* (JWT)"| API["Django 5.2 + DRF REST API"]
        API --> AUTH["Accounts & RBAC<br/>(IsInvestigator, IsApplicationAdministrator)"]
    end

    subgraph DSPath["Batch Dataset Path"]
        direction LR
        UP["Dataset Upload"] --> DS["Dataset Adapters<br/>(CICIDS2017, NSL-KDD, UNSW-NB15)"] --> VAL["Schema Validation"]
    end

    subgraph LivePath["Live Capture Path"]
        direction LR
        NPCAP["Native Npcap Source<br/>(Preflight Verified;<br/>Reception Unverified)"] --> ENG["PacketCaptureEngine<br/>(Scapy / Npcap)"]
        SYN["Synthetic Lab Injection<br/>(Tested Synthetic Input;<br/>synthetic_lab Mode)"] --> FT["FlowTable"]
        ENG --> FT
        FT --> FX["FeatureExtractor<br/>(8 CICIDS2017 Features)"] --> IQ["Bounded<br/>InferenceQueue"] --> LW["LiveInferenceWorker<br/>(Session Snapshot)"]
    end

    subgraph InfOut["Shared Supervised Inference & Detection Outputs"]
        direction LR
        SUP["Supervised InferenceService<br/>(Pinned CICIDS2017 RF v2 Baseline;<br/>SHA-256 + Path Guard)"]
        SUP -->|"Batch"| DET["DetectionRecord &<br/>SHAP TreeExplainer"] --> ALT["SecurityAlert &<br/>CorrelationEvidenceRecord"] --> INC["Incident &<br/>Triage Workflow"]
        SUP -->|"Live"| LDET["LiveDetection<br/>(Non-Benign Flows)"]
    end

    subgraph GovSec["Governance, Experimental, Simulation & P7 Security"]
        direction LR
        GOV["P5 Model Governance<br/>(Approval, Activation, Rollback;<br/>No Auto-Activation; Offline<br/>Comparative Models Separate)"]
        EXP["P3 Anomaly Lab<br/>(Experimental Offline Only:<br/>Isolation Forest, OC-SVM)"]
        RESP["P6 Threat Response<br/>(SIMULATED ONLY — synthetic_lab,<br/>LabPolicySimulator; No Real Firewall)"]
        AUD["P7 Security & Hardening<br/>(AuditLog, RedactingFormatter,<br/>SQLite/PG Backup & Retention Dry-Run)"]
    end

    API --> UP
    API --> NPCAP
    API --> SYN
    VAL --> SUP
    LW --> SUP
    API --> GOV
    API --> EXP
    API --> RESP
    API --> AUD
```

## 2. Backend Modules (`backend/`)
- **`accounts/`**: JWT authentication, `UserProfile` roles (`standard_user`, `investigator`, `administrator`), RBAC permission classes (`IsInvestigator`, `IsApplicationAdministrator`).
- **`datasets/`**: Multi-dataset adapter registry (`adapters_registry.py`, `adapters.py`) supporting CICIDS2017, NSL-KDD, and UNSW-NB15.
- **`machine_learning/`**: Supervised training/evaluation (`pipeline.py`, `comparative_eval.py`: Decision Tree, Random Forest, Calibrated SVM, MLP), `InferenceService` (`inference_service.py`), `path_guard.py`, `governance_service.py` (P5 lifecycle, approval, single-active `ModelDeploymentTarget`, `ModelDeploymentHistory`), and experimental P3 anomaly detection (`anomaly_pipeline.py`, `ExperimentalAnomalyModel`).
- **`network/`**: `LiveCaptureCoordinator` (`live_capture_coordinator.py`), `CaptureSession` persistence, `PacketCaptureEngine`, `FlowTable`, `FeatureExtractor`, bounded `InferenceQueue`, and `LiveInferenceWorker` / `ShadowInferenceWorker`.
- **`detection/`, `alerts/`, `incidents/`, `reports/`**: `DetectionRecord` / `LiveDetection` with provenance fields, `CorrelationEvidenceRecord`, `SecurityAlert` + `AlertAuditHistory`, `Incident`, and CSV formula-safe `ReportExportView` (`csv_safe_cell`).
- **`response/`**: P6 safe threat-response workflow (`ThreatResponseRecommendation`, `ThreatResponseAction`, `LabSimulationEvent`), `ResponsePolicyEngine` (`p6-v1.0`), non-mutating `run_dry_run()`, and `LabPolicySimulator` (`synthetic_lab` only; **no real network enforcement**).
- **`audit/`**: `AuditLog`, `privacy.py` (`SensitiveDataFilter`, `RedactingFormatter`), `backup_service.py` (`backup_cyberkavach`, `verify_backup_restore`), and `retention_service.py` (`manage_retention --dry-run`).

## 3. Frontend Workspaces (`frontend/src/`)
- **Standard User:** `Overview`, `Datasets`, `ThreatDetection`, `DetectionHistory`, `MLAnalytics`, `Explainability`, `Reports`, `Settings`.
- **Investigator:** `InvestigatorOverview`, `InvestigationQueue`, `SecurityAlerts` (with `ThreatResponsePanel`), `IncidentInvestigation`, `LiveMonitoring`, `NetworkMonitor`, `AnomalyLab` (experimental).
- **Administrator:** `AdminOverview` (with `ThreatResponsePanel`), `UserManagement`, `InvestigatorManagement`, `AccessControlGovernance`, `DatasetAdministration`, `ModelManagement` (P5 Governance), `SystemHealthDiagnostics`, `AdminAuditLogs`, `AdminSettings`.
