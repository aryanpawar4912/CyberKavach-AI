# CyberKavach AI — P2: Neural Network, Calibrated SVM, and Multi-Dataset Model Evaluation Report

**Project:** `D:\Development\CyberKavachAI`  
**Branch:** `feature/synopsis-alignment` (branched from `v1.0.0-academic-demo` at `eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb`)  
**Validated Random Forest v2 SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` (verified unchanged)  
**Installed Scikit-Learn Version:** `1.9.1`  
**Commit / Push Status:** Uncommitted working tree (no commits or pushes performed)

---

## 1. Algorithms Implemented
`backend/machine_learning/pipeline.py` (`build_model_instance()`) and `backend/machine_learning/models.py` (`TrainedModel.MODEL_CHOICES`) now support:
1. **Decision Tree** (`decision_tree`): `DecisionTreeClassifier(max_depth=12, random_state=42)` (existing).
2. **Random Forest** (`random_forest`): `RandomForestClassifier(n_estimators=50, max_depth=12, random_state=42, n_jobs=-1)` (existing; pinned v2 benchmark artifact preserved).
3. **Calibrated Support Vector Machine** (`svm`): `CalibratedClassifierCV(estimator=LinearSVC(max_iter=2000, random_state=42, dual='auto'), method='sigmoid', cv=cv_folds)`.
4. **Neural Network (MLP)** (`mlp`): `MLPClassifier(hidden_layer_sizes=(128, 64), activation='relu', solver='adam', early_stopping=True, max_iter=100, random_state=42)`.
5. **Existing Additional Baselines:** `knn`, `logistic_regression`, `naive_bayes`.

---

## 2. MLP Architecture
- **Estimator:** `sklearn.neural_network.MLPClassifier` (zero TensorFlow/PyTorch/GPU dependencies).
- **Default Hyperparameters:** `hidden_layer_sizes=(128, 64)`, `activation='relu'`, `solver='adam'`, `early_stopping=True`, `max_iter=100`, `random_state=42`. All valid `MLPClassifier` hyperparameters are configurable via `hyperparams`.
- **Preprocessing Pipeline:** `ColumnTransformer` with `SimpleImputer(strategy='median')` for numeric columns and `SimpleImputer(strategy='constant', fill_value='__missing__')` + `OneHotEncoder(handle_unknown='ignore', dtype=float)` for categorical columns, followed by `StandardScaler(with_mean=False)` fit **strictly on the training split**.
- **Honest Convergence Tracking:** `train_threat_model()` and `run_comparative_evaluation()` capture `ConvergenceWarning` via `warnings.catch_warnings(record=True)` and inspect `clf.n_iter_` vs `clf.max_iter`, recording `converged: False` and explicit warnings in `training_metadata` if training hits `max_iter` without converging.

---

## 3. SVM Calibration Approach
- **Scikit-Learn 1.9.1 Compatibility:** Verified `CalibratedClassifierCV(estimator=None, *, method='sigmoid', cv=None, n_jobs=None, ensemble='auto')`.
- **Calibration Fit Isolation:** `CalibratedClassifierCV` is fit **exclusively** on `(X_train_scaled, y_train)` — never on the held-out test split.
- **Small Class-Count Safety:** `cv_folds` is clamped to `max(2, min(requested_cv, min_train_count))` and rejects `min_class_count < 2` with `ValueError`.
- **Feature Importance:** `train_threat_model()` extracts mean absolute `coef_` across `clf.calibrated_classifiers_` so linear feature-importance reporting works for calibrated SVM.
- **Backward Compatibility:** `predict_with_artifact()` checks `hasattr(model, 'predict_proba')` so legacy uncalibrated `LinearSVC` artifacts continue to return `confidences=None` without error.

---

## 4. Dataset-Specific Training Design
- **P1 Adapter Integration:** `train_threat_model()` in `backend/machine_learning/pipeline.py` routes `cicids2017`, `nsl_kdd`, and `unsw_nb15` datasets through `validate_and_adapt_dataset()` (`backend/datasets/adapters.py` / `adapters_registry.py`), consuming exact feature columns, normalized labels, numeric/categorical column lists, schema version, and provenance.
- **Strict Schema Isolation:** NSL-KDD (`41` features), UNSW-NB15 (`42+` features), and CICIDS2017 (`8` or full features) are never combined into a single feature matrix, and `DetectionPredictView` blocks NSL-KDD/UNSW-NB15 from the pinned 8-feature CICIDS2017 Random Forest.
- **Target Leakage Prevention:** NSL-KDD `difficulty_level` and UNSW-NB15 `id` + opposite target column (`label` vs `attack_cat`) are excluded before splitting and preprocessing.

---

## 5. Evaluation Methodology
- **Runner:** `backend/machine_learning/evaluation/comparative_eval.py` (`run_comparative_evaluation()`).
- **Split Strategies:**
  - **CICIDS2017:** `GroupShuffleSplit` on exact feature-vector hashes when sufficient unique groups exist, preventing duplicate-group leakage.
  - **NSL-KDD / UNSW-NB15:** Supports explicit official `df_train` / `df_test` splits (`official_explicit_train_test`) without mixing test rows into training; falls back to stratified holdout on single-file uploads.
- **Metrics Reported:** Accuracy, Balanced Accuracy, Macro Precision, Macro Recall, Macro F1, Weighted Precision/Recall/F1, Per-Class Precision/Recall/F1, Confusion Matrix, Benign/Normal False-Positive Rate, Macro-OvR / Binary ROC-AUC, Training Duration, Inference Duration, and Convergence Status.

---

## 6. Actual Benchmark Results & Dataset Availability
- **CICIDS2017 (Pinned Random Forest v2 Baseline — Verified Held-Out Test Partition):**
  From `phase5_evaluation_workspace/final_test_evaluation/test_metrics.json` (392,630 observations across 291,376 unique groups):
  - Accuracy: **99.61%**, Balanced Accuracy: **99.79%**, Macro-F1: **94.18%**, Weighted-F1: **99.65%**.
- **NSL-KDD Official (`KDDTrain+` / `KDDTest+`) Full-Scale Benchmark:** **NOT RUN** — official raw `KDDTrain+` / `KDDTest+` files are not present on disk in `D:\Development\CyberKavachAI` or `D:\Development\CyberKavachAI-local-preservation`.
- **UNSW-NB15 Official Full-Scale Benchmark:** **NOT RUN** — official raw UNSW-NB15 CSV files are not present on disk.
- **Deterministic Comparative Suite Verification:** Executed across all 4 algorithms (`decision_tree`, `random_forest`, `svm`, `mlp`) on deterministic CICIDS2017, NSL-KDD (explicit train/test split), and UNSW-NB15 (`attack_cat`) fixtures in `test_p2_ml_expansion.py`.

---

## 7. Artifact Provenance & Integrity
- **Database Schema (`backend/machine_learning/models.py` + migrations `0004`, `0005`):**
  `TrainedModel` now persists `dataset_schema_version`, `target_mode`, `artifact_sha256`, and `training_metadata` JSON.
- **Integrity Verification:** `predict_with_artifact(..., expected_sha256=...)` computes the file SHA-256 before `joblib.load()` and raises `ValueError` on mismatch (never silently substituting a different model).
- **Safe Defaults:** Newly trained artifacts are never auto-activated for live monitoring; the pinned Random Forest v2 (`bb006b727697...`) remains unchanged. Training remains restricted to `IsApplicationAdministrator`.

---

## 8. SHAP Compatibility
- Tree models (`random_forest`, `decision_tree`) continue to use `TreeExplainer` in `backend/machine_learning/shap_engine.py`.
- Non-tree models (`mlp`, calibrated `svm`) raise `UnsupportedModelError` and return `HTTP 422` (`status: "unsupported"`, `explanation_available: false`) from `GET /api/v1/explainability/detections/{id}/`, without fabricating TreeExplainer values.

---

## 9. Frontend Integration
- [MLAnalytics.jsx](file:///D:/Development/CyberKavachAI/frontend/src/pages/MLAnalytics.jsx): Added `Neural Network (MLP)` (`mlp`) and `Support Vector Machine (Calibrated)` (`svm`), plus `balanced_accuracy`, `macro_f1`, `roc_auc`, `dataset_schema_version`, and convergence-warning display.
- [ThreatDetection.jsx](file:///D:/Development/CyberKavachAI/frontend/src/pages/ThreatDetection.jsx): Added `mlp` and updated `svm` label.
- [ModelManagement.jsx](file:///D:/Development/CyberKavachAI/frontend/src/pages/admin/ModelManagement.jsx): Removed hardcoded fallback percentages (`98.7%`, etc.) and replaced static `DEPLOYED` badge with truthful `EVALUATED · VERIFIED`, `EVALUATION INCOMPLETE`, and `ARTIFACT UNAVAILABLE` states.

---

## 10. Automated Test & Build Results
- **Django System Check:** `backend\venv\Scripts\python.exe backend\manage.py check` -> `System check identified no issues (0 silenced).`
- **Migration Check:** `backend\venv\Scripts\python.exe backend\manage.py makemigrations --check --dry-run` -> `No changes detected`
- **Backend Test Suite:**
  `backend\venv\Scripts\python.exe backend\manage.py test tests.test_p2_ml_expansion tests.test_p1_multi_dataset_adapters tests.test_ml_algorithms_validation tests.test_ml_integration tests.test_shap_explainability tests.test_core tests.test_system_security_edge_cases --verbosity=2`
  - **Result:** **85 tests ran in 50.051s — OK (0 failures, 0 errors)**
- **Frontend Production Build:** `cd frontend; npm run build` (`vite build`) -> **Built in 2.19s (0 errors)**.

---

## 11. Known Limitations
- Full-scale multi-algorithm benchmarks on official NSL-KDD (`KDDTrain+`/`KDDTest+`) and UNSW-NB15 CSVs remain `NOT RUN` until those official datasets are placed in the local workspace.
- `MLPClassifier` and `CalibratedClassifierCV` do not support `TreeExplainer` SHAP attributions (honestly reported as unsupported).

---

## 12. P3 Readiness
P2 is complete and verified. The pipeline, comparative evaluator, and SHA-256-verified artifact model are ready for **P3 (Experimental Unknown-Attack Anomaly Detection with `IsolationForest` and `OneClassSVM`)**.
