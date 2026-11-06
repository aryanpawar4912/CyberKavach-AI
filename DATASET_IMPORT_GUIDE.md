# CICIDS2017 Local Dataset Import

The local importer registers CSV files with the existing Dataset repository. It
does not upload, copy, rename, modify, or remove source files, and it does not
train models.

## Configure the source directory

By default, the backend scans:

```text
backend/datasets/CICIDS2017/raw/
```

Set `CICIDS2017_DATASET_DIR` in the backend environment to use another directory.
An unset value uses the default above; a relative value is resolved from the
backend directory. Only CSV files directly inside this configured directory are
considered. Symlinks resolving outside it are rejected. The API accepts file
record IDs, never client-supplied filesystem paths.

For production, mount the source directory into the backend runtime and set the
environment variable there. The files must be available to the backend machine;
placing them only in the frontend or on a developer workstation will not make
them discoverable by a deployed backend.

## Run a local import

1. Apply migrations from `backend/`:

   ```powershell
   python manage.py migrate
   ```

2. Sign in to CyberKavach AI and open **Dataset Repository**.
3. Choose **Discover Local Datasets**. Discovery records filename, file size,
   SHA-256, source, discovery time, and status.
4. Select files and choose **Import Selected**, or choose **Import All**.
5. Follow the persisted import progress. Completed datasets become available in
   the repository and Threat Detection dataset selector.

Discovery and import require an authenticated user. Importing performs no
automatic model training. The web process starts a background import thread;
keep that backend process running until the job completes. If the process stops,
the source files remain untouched and the discovered entries can be rediscovered
and retried.

## REST endpoints

All endpoints are under `/api/v1/datasets/` and use the application's normal
JWT/session authentication.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/` | List registered non-demo datasets (paginated) |
| `POST` | `/discover/` | Scan the configured directory and calculate file hashes |
| `GET` | `/discovered/` | List discovered files and their import/validation state |
| `POST` | `/import/` | Queue selected discovered IDs: `{"file_ids": [1, 2]}` |
| `GET` | `/import-progress/<job_id>/` | Read progress for the requesting user's import job |
| `GET` | `/<dataset_id>/` | Retrieve a registered dataset |
| `GET` | `/<dataset_id>/statistics/` | Retrieve stored dataset statistics |
| `GET` | `/<dataset_id>/quality/` | Retrieve validation and data-quality report |
| `GET` | `/<dataset_id>/labels/` | Retrieve actual target-label distribution |

Discovery never returns a server filesystem path. The file SHA-256 and relative
source filename are retained as repository metadata.

## Status and validation

Each discovered file has one of these states:

- **Pending**: discovered and awaiting import.
- **Scanning**: the source file is being rechecked before validation.
- **Validating**: CSV chunks are being parsed and summarized.
- **Imported**: validation and database registration both completed.
- **Failed**: the file could not be safely read or validated; the error is
  recorded and the file can be selected for a later retry.
- **Duplicate**: its SHA-256 matches a previously imported local file; no
  second Dataset row is created.

The import reads at most 25,000 CSV rows per pandas chunk. Its quality report
includes row/column counts, normalized column names, recognized schema, label
column, original non-empty label values and counts, missing values, positive and
negative infinity counts, invalid/empty record counts, and duplicate-row count.
Duplicate rows are identified with pandas 64-bit row hashes stored in a
temporary SQLite database, avoiding an in-memory collection of all rows.
Malformed CSVs, empty datasets, missing target columns, and files with no usable
target labels fail validation. CICIDS2017 feature columns are checked for values
that cannot be parsed numerically.

The metadata is stored in the existing `Dataset` model; local source details,
hash/version, validation report, and import state are stored in `DatasetFile`.
Imported datasets use `Dataset.status="ready"` so existing training and
detection flows continue to recognize them. Their `FileField` remains empty:
the ML training and inference code resolves the file through the restricted
local-source service instead of copying a large CSV into media storage.

An interrupted file remains retryable. Rediscover local files to refresh
non-terminal discovery states, then select and import the pending/failed file
again. The importer rechecks size and SHA-256 before parsing and uses a database
transaction for Dataset registration, so a partially validated file is never
reported as imported.

## CICIDS2017 source filenames

The importer discovers CSV files without relying on filename capitalization.
The benchmark files commonly use variants such as `DDos` and `DDoS`; filenames
are preserved as found, while attack labels are preserved from their CSV values.
