# SecureVision Architectural Decision Log
### D-001: Pinned Tooling
* **Decision:** Python 3.12, scikit-learn 1.4.1.post1, XGBoost 2.0.3, FastAPI 0.110.0, next@16.4.0, react@19.3.0.
### D-003, D-004, D-005
* **Decision:** [SUPERSEDED]
### D-006: Environment Execution Policy
* **Decision:** Disabled Windows 11 Smart App Control for C++ extensions. WSL2/Docker rejected to maintain local access.
### D-007: 30-Day Label Horizon
* **Decision:** Positive ONLY if KEV date <= published_date + 30 days. All others are negatives.
### D-008: Model Artifact Hashing
* **Decision:** Models saved via joblib must have SHA-256 hashes recorded.
### D-009: Strict Chronological Splitting
* **Decision:** Train (2022-2024), Val (2025), Test (2026).
### D-010: Median Imputation & Baseline Tie-Breaking
* **Decision:** Missing CVSS imputed using train median (6.7). CVSS Baseline PR-AUC uses uniform random noise for tie-breaking.
### D-011: EPSS Baseline
* **Decision:** EPSS remains 'hindsight' until daily t+1 archives are ingested.
### D-012: Next.js Upgrade
* **Decision:** Upgraded from vulnerable next@14.1.4 to next@16.4.0 to resolve CVE-2025-29927.
### D-013: NLP Headline Model & Blacklist
* **Decision:** Headline model uses TF-IDF on descriptions. Vendor names are KEPT. Post-publication exploitation wording is BLACKLISTED via Regex.
### D-014: Same-Day Positives
* **Decision:** Positives published to KEV on/before NVD pub are valid triage targets.
### D-015: Prospective Holdout
* **Decision:** The 2026 test set was prematurely scored. A future prospective holdout (CVEs published after freeze date) will act as the true pristine test set.
### D-016: Rejected CVEs
* **Decision:** NVD API returns rejected CVEs by default. Our local pipeline drops them, creating a volume discrepancy.

### D-017: 2026 Test Set Size Correction
* **Decision:** The earlier 60,052 row figure improperly excluded September 8th (1,559 CVEs), contradicting the stated <= 2026-09-08 rule. The master rebuild enforces the correct 61,611 row count.

### D-018: Master & Split Regeneration
* **Decision:** Master was rebuilt to hardcode the 30-day label and purge rejected CVEs. All splits were regenerated, accounting for the changed dataset hashes despite stable row counts.

### D-019: Boundary Day Audit Limitation
* **Decision:** The KEV snapshot was downloaded at 08:01 UTC on Oct 8, meaning CVEs published late on Sep 8 only had ~29.5 days of observation. Excluded via sensitivity analysis, this boundary effect did not alter the negative outcome.

### D-020: P5 Final Test Result
* **Decision:** The v1 text-based XGBoost model is formally declared a negative result, failing to outperform CVSS on held-out PR-AUC and underperforming at top-500 triage precision.

### D-021: TF-IDF Mask Defect (Resolved)
* **Decision:** The initial report of "attacker" surviving the regex mask was a hallucination caused by the incident in D-022. Programmatic validation confirms the e.IGNORECASE mask successfully removed all targeted exploit variants from the vocabulary.

### D-022: Reporting Artifact Hallucination
* **Decision:** A prior evaluation report displayed an improperly reconstructed configuration summary rather than verbatim file contents. All future file contents will be presented strictly via terminal output commands (Get-Content, 	ype, cat).

### D-023: Additive ML Advisory and Frozen Artifact Use
* **Decision:** Keep the existing 320-rule deterministic matrix as the sole source of `priority_tier` and score. The calibrated XGBoost likelihood and its exposure/criticality-adjusted risk are supplemental, experimental fields only; unavailable predictions remain null with an explicit reason.
* **Frozen headline artifact:** `headline_model_calibrated.joblib` named by `frozen_config.json`, SHA-256 `1390b1e65ff9bbf9dc3a3f37659a577c32af0f7aac9bb47711f8394331bc8ed1`. The runtime copy in `ml/models/` was byte-verified against that hash. The model requires 152 ordered features: CVSS score/missing indicator; CVSS vector categories; CWE categories; and 100 description TF-IDF terms. KEV and EPSS are not model features. The compatible TF-IDF transformer was regenerated from the frozen 2022-2024 training descriptions using the configured blacklist and TF-IDF settings; its 100-term vocabulary hash matches `frozen_config.json` (`35af7ab9e1cab7dbd5e035a47ad24b36913800819eaefac45ee99c2efdf3931e`). Existing incompatible transformer artifacts are not used.
* **Risk formula:** `ml_risk = ml_likelihood × exposure_factor × criticality_factor`. Exposure is 1.5 for Internet and 1.0 for Internal. Criticality 1-5 maps linearly to 0.6, 0.8, 1.0, 1.2, and 1.4. Implementation constants and recommended-action templates live in `backend/rules_config.py`.
* **Threshold method:** Compute risk on the 2025 validation-set likelihoods for each of the ten supported exposure/criticality contexts (48,152 validation CVEs; 481,520 risk values). Set Critical at or above P99 (`0.044082497805356974`), High at or above P90 (`0.007056011210661384`), Medium at or above P50 (`0.0008546133991330863`), and Low below P50. No test-set observations were used.
* **Explanations and dependencies:** SHAP is not installed; use XGBoost native `pred_contribs` for the top three factors. `requirements.txt` already pins XGBoost 2.0.3, scikit-learn 1.4.1.post1, and joblib 1.6.0; the current runtime matches these pins. The frozen config does not record artifact-producer versions, so exact train-time package parity cannot be independently established.
* **Model Results:** Read only recorded files in `docs/results/`. Logistic Regression validation PR-AUC results exist; no Random Forest metric result is recorded. Missing precision/recall/F1/ROC-AUC values remain not available. EPSS is labeled hindsight. The test-set negative result remains explicit and does not change the deterministic tier.
* **Conclusion:** Held-out XGBoost PR-AUC was 0.0114 versus CVSS 0.0117; top-K precision was also lower at P@100 and P@500. This offline evaluation did not demonstrate an improvement over CVSS; operational tier use depends on the selected priority mode.

### D-024: Asset Inventory Metadata and Lifecycle
* **Decision:** Add `type`, `ip_or_domain`, `owner`, and `environment` as additive asset fields. Existing rows migrate with `type=Other`, blank address/owner, and `environment=Unknown`; type/environment choices and limits live in `backend/rules_config.py`. Admins and analysts may create, edit, and delete assets. Deletion is blocked while any finding references the asset. Asset changes and their audit records share one transaction.

### D-025: Login Throttling and Password Hash Compatibility
* **Decision:** Limit each normalized username + direct client IP to five login attempts in a rolling 15-minute window; the next request returns HTTP 429. State is bounded, process-local memory, so deployments with multiple workers need a shared rate-limit backend for cross-process enforcement.
* **Password hashing:** Keep PBKDF2-HMAC-SHA256, 600k iterations instead of argon2/bcrypt. This preserves existing password hashes and avoids a migration/dependency change; changing the password-hashing scheme is outside this gap closure.

### D-026: CVE Lookup Source
* **Decision:** Use `data/processed/master_cves_2026-10-08.csv` when present. The file is read lazily and individual identifier/search results are cached in memory; searches return at most 100 results. If the file is absent, use the `cves` cache table and fill it from successful threat-intelligence lookups. With the prepared file present, startup skips creating the `cves` table and does not write to the dataset. KEV and EPSS remain excluded from ML model features.

### D-027: Refresh-Token Deviation
* **Decision:** Do not add refresh tokens in this change. A secure refresh lifecycle requires token rotation/revocation and frontend session-handling changes, which is not a small additive change; the existing 30-minute access-token behavior remains.

### D-028: Dashboard Screen 2 Metrics
* **Decision:** Dashboard asset/open totals come from current database records. “Fixed this month” counts currently resolved findings with a recorded resolution audit event in the current UTC month; findings without audit history are not inferred as recently fixed.

### D-029: P12-P13 Synthetic Docker Demo and Deployment Deviations
* **Decision:** Docker Compose starts the frontend and backend against a dedicated `securevision_demo_data` named volume containing `/data/securevision_demo.db`. It does not bind-mount either repository database. Ports are bound to loopback for the local demo. The container database is SQLite; PostgreSQL is not configured or verified in this delivery.
* **Secrets:** Compose requires `SECRET_KEY` and `ADMIN_INITIAL_PASSWORD` from the operator's `.env`, based on `.env.example`. The examples are blank; no secrets are copied into either image. The container always overrides `DATABASE_URL` with the isolated demo database path.
* **Synthetic records:** The seed inputs in `backend/rules_config.py` are explicitly synthetic. `backend/demo_seed.py` only accepts the isolated demo `DATABASE_URL`, seeds only an empty inventory, and never clears or replaces existing records. Synthetic seed model advisories are unavailable until actual enrichment is supplied; no predicted value is fabricated. A build-time `NEXT_PUBLIC_DEMO_MODE` flag controls the UI synthetic-data label.
* **CVE source trade-off:** Live NVD/FIRST provider requests remain the runtime threat-intelligence path, subject to availability. The prepared `data/processed/master_cves_2026-10-08.csv` remains the local `/cves` catalog when present, but is excluded from the Docker image because it is 201,498,667 bytes; Docker therefore uses the database-cache fallback for `/cves`. The three static entries in `backend/threat_intel.py:DEMO_CACHE` remain clearly identified in the demo documentation as illustrative fixtures, not authoritative current values.
* **Scoring and model:** Keep the existing 320-rule matrix as the sole source of `priority_tier`. The ML risk calculation remains `likelihood × exposure_factor × criticality_factor`, is shown only as an advisory, and uses no KEV/EPSS features. The measured negative held-out result remains unchanged and is not reframed as a successful model outcome.
* **Authentication:** Retain PBKDF2-HMAC-SHA256 at 600,000 iterations rather than migrate existing hashes to Argon2/bcrypt. Refresh tokens remain deferred; login throttling remains process-local.
* **Status vocabulary:** Persist and display `Resolved`; do not rename it to `fixed`. “Fixed this month” is a dashboard aggregate backed by resolution audit events, not a finding status.
* **Blueprint traceability:** The master blueprint was not present in the checkout. The P8-P12 mapping and viva notes are explicitly provisional and do not claim to reproduce missing acceptance-criteria or viva wording.
* **Container verification:** `docker compose config` succeeded with temporary validation-only environment values. The Docker CLI is installed, but `docker info` could not connect to the Docker Desktop Linux engine; image build and container startup are therefore unverified in this environment.

### D-030: PostgreSQL Database of Record
* **Decision:** Supersede D-029's SQLite database choice. PostgreSQL 16 is now the application database; `DATABASE_URL` is mandatory and drives SQLAlchemy and Alembic. The pinned `psycopg2-binary` driver is used through `postgresql+psycopg2`.
* **Schema ownership:** Alembic applies the initial model schema before startup. It includes asset metadata and review fields, full finding-score ML history fields, the CVE cache table, login audit rows, the findings asset/CVE indexes, and PostgreSQL audit-log mutation triggers. There are no import-time `create_all` calls or raw startup ALTER migrations. The ORM's audit immutability guards remain.
* **PostgreSQL differences:** CVE-cache and export search/filter normalization is performed in Python rather than relying on dialect-specific `ILIKE` or SQLite collation behavior; CVE duplicate matching and username uniqueness checks also normalize values in Python. Canonical priority comparisons use exact stored tier values. PostgreSQL owns native boolean, JSON, and timezone-aware timestamp behavior.
* **Compose and local setup:** Compose runs PostgreSQL 16 with a named data volume and env-supplied credentials; no database host port is published by default. Local development opts into a separate loopback-only port override. The backend waits for PostgreSQL health, migrates before serving, and only seeds synthetic rows when the explicit demo-mode environment flag is enabled.
* **Testing:** Default tests use temporary isolated SQLite fixtures. The PostgreSQL test profile runs the full suite with per-test disposable PostgreSQL schemas and verifies the migrated schema and UPDATE/DELETE audit triggers. The same test suite must pass on both paths; recorded counts belong in the validation report after execution.
* **Manual data conversion:** `scripts/sqlite_to_postgres.py` is never called automatically. It accepts source/target URLs, opens the SQLite source read-only, requires an empty migrated PostgreSQL target, copies users/assets/findings/score history/audit rows including IDs and timestamps, fills only missing legacy asset metadata from `backend/rules_config.py`, interprets SQLite-naive audit timestamps as UTC consistently with the API, resets sequences, and checks row counts. It must not be run as part of routine startup or tests.
* **Safety and model scope:** No SQLite database file, frozen model/configuration, or `docs/results` content is part of the migration procedure. No model feature or score changes; KEV and EPSS remain excluded from ML features.

### D-031: PostgreSQL Migration Verification Safety Boundary
* **Decision:** Verify runtime behavior only in the explicitly named `sv_verify` Compose project with throwaway credentials supplied through process environment variables. Inspect its containers and volumes before any cleanup; never use the default Compose project or the existing local database files.
* **Local setup:** `setup_dev.ps1` refuses to change an existing `backend/.env` unless the operator explicitly passes `-UpdateExisting`. Do not run that opt-in in this checkout because it would alter existing user configuration and start PostgreSQL under the default Compose project. The default refusal and the SQLite URL startup guard were verified without changing the existing file.
* **Fresh local setup:** A clean `setup_dev.ps1` run was not attempted because the existing configuration and default Compose project are user state. The literal README initialization command is therefore unverified in a fresh shell.
* **Synthetic migration fixture:** Any migration-script test uses a newly created temporary synthetic SQLite source and the isolated verification PostgreSQL database only. Do not open or modify pre-existing SQLite/database files.
* **Superseded runtime note:** D-029's container-unverified note was an earlier checkpoint. The isolated PostgreSQL Compose stack was subsequently built, started, and exercised through the application API.
* **Audit immutability:** Initial PostgreSQL verification confirmed UPDATE/DELETE triggers but allowed TRUNCATE. Additive migration `0002_audit_truncate` installs a statement-level TRUNCATE trigger; direct PostgreSQL probes confirmed UPDATE, DELETE, and TRUNCATE are rejected without changing audit rows.
* **Container startup:** The first isolated startup failed with `/bin/sh: set: Illegal option -`; `docker-entrypoint.sh` was confirmed to contain CRLF on every line. `.gitattributes` now forces LF, and a clean PostgreSQL startup succeeded.
* **Database role and constraints:** The isolated application role `sv_verify_user` has `rolsuper=true`; this is a least-privilege deployment limitation, not a production-ready role configuration. `users.username` is unique; asset names and `(findings.asset_id, findings.cve_id)` have no unique constraint. `findings.final_priority` is not present in this schema revision.
* **Synthetic migration evidence:** A new throwaway SQLite database copied one user, one asset, one finding, two score-history rows, and one audit row into a fresh migrated PostgreSQL database. IDs and timestamp were preserved, legacy asset metadata received defaults, source SHA-256 stayed unchanged, the next user sequence ID was 8, and a rerun refused to merge into the nonempty target.
* **Migration lifecycle:** On a disposable PostgreSQL database, two successive `alembic upgrade head` calls and `alembic check` succeeded; `alembic downgrade base` followed by `alembic upgrade head` also succeeded.
* **CVE catalog packaging:** `data/processed/master_cves_2026-10-08.csv` exists only as ignored local data, is not tracked, and is excluded from Docker builds. Fresh clones and the Docker image rely on the PostgreSQL cache and external NVD/FIRST provider availability when the prepared catalog is absent.
* **PostgreSQL test profile:** The first full profile run exposed that the Docker test container did not contain the SQLite conversion script used by its regression test. Commit `e3bc003` mounts `scripts/` read-only in the test service; the focused regression test then passed.
* **Windows fast-suite stability:** The CLI subprocess regression passed alone but returned Windows status `0xC000070A` when run after the resource-heavy tests. Its test module now sorts early; the complete fast suite passed with 466 passed, 4 PostgreSQL-only skips, and 98 warnings.
* **Final test results:** The isolated PostgreSQL Compose profile passed 470 tests with 98 warnings. In the fast suite, the four PostgreSQL-only skips were the schema/index test, UPDATE and DELETE trigger cases, and TRUNCATE trigger case; each reports that PostgreSQL integration tests require PostgreSQL. The 98 warnings were 96 httpx `app` shortcut deprecations, one `python_multipart` pending deprecation, and one AnyIO `BlockingPortal` deprecation.
* **Cleanup:** `docker compose -p sv_verify down -v` removed the isolated containers and its one named volume. All 19 pre-existing volumes and all non-`sv_verify` containers matched the pre-cleanup inventory.

### D-032: PostgreSQL Uniqueness, Runtime Role, and Optional CVE Catalog
* **Decision:** Supersede D-031's known app-superuser limitation and uniqueness gap. Migration `0003_app_constraints` requires case-insensitive uniqueness for asset names and uniqueness for `(asset_id, cve_id)`. It first lists duplicate records and aborts without applying changes; finding duplicates may be reviewed with the manual-only `scripts/dedupe_postgres.py`, which defaults to dry-run and requires `--apply` to move score history to the oldest finding and delete later duplicates. Asset-name duplicates require manual renaming.
* **Roles:** `DATABASE_URL` is the runtime app role and `MIGRATION_DATABASE_URL` is the owner/migrator URL used by Alembic. Compose creates a `NOSUPERUSER`, non-DDL app role from environment-supplied credentials. The app receives DML on application tables, SELECT/INSERT only on audit logs, sequence USAGE, and no schema CREATE or table ownership. Default privileges grant future owner-created tables/sequences; the audit table remains explicitly restricted.
* **Concurrency/API:** Asset name conflicts return HTTP 409 with a user-readable message. PostgreSQL scans use `INSERT ... ON CONFLICT DO NOTHING` and read/update the committed finding within the same transaction, preserving score history and upsert behavior. CSV commits return HTTP 409 on concurrent database conflicts and already mark repeated file rows as skipped duplicates. The frontend displays API error details in its existing action alert.
* **CVE/ML packaging:** The dated prepared dataset remains ignored and is not included in the Docker image. `CVE_DATASET_PATH` is configurable; Compose's optional `docker-compose.cve-dataset.yml` mount is read-only. Dataset lookup responses identify the source, and scans can use its description when live provider lookup is offline. Dataset size is 201,498,667 bytes; inference model and runtime-read file sizes are documented in the README.
* **Verification:** In the scratch copy and isolated `sv_verify2` project, the PostgreSQL suite passed 480 tests with one expected skip because the test image intentionally omits the prepared dataset; the mounted dataset was separately exercised through `/cves` and `/scan`. Fast tests passed 469 tests with 12 PostgreSQL-only skips. Alembic upgrade twice, check, downgrade/upgrade, restart persistence, app-role permissions, API conflicts, and both Compose configurations passed. Container inference loaded `CalibratedClassifierCV` and `TfidfVectorizer` (152 features); XGBoost 2.0.3, scikit-learn 1.4.1.post1, and joblib 1.6.0 match the pins, and a real-CVE scan returned an ML likelihood. The backend image contained no `.env`, database, or training-data files. Frontend lint, type-check, build, and audit passed; clean local `npm install` was blocked by npm registry idle timeout, but the README frontend workflow served successfully using the available dependency tree and the Docker frontend built and served. The original `backend/.env` hash and all pre-existing Docker containers/volumes remained unchanged; only `sv_verify2` was cleaned up. No proposal-parity work was started.
### D-033: Persisted Priority Modes and Known-Exploited Floor
* **Decision:** Supersede D-023 and D-029's "rule tier is the only live priority" statements. `PRIORITY_MODE` is `deterministic` by default (safest given the recorded negative test comparison) or `ml_asset`. `final_priority` and `priority_source` are persisted on each finding and drive dashboard counts, queue filtering/sorting, and CSV/PDF reports. `priority_tier` in score history remains the 320-rule result and is returned as `rule_priority_tier` for the drawer cross-check.
* **ML mode:** If an ML priority is available, `ml_asset` stores it with source `ml`; if unavailable, it stores the deterministic 320-rule tier with source `rules`. The rules layer applies `KNOWN_EXPLOITED_FLOOR = "High"` after ML priority selection for KEV-flagged findings; it changes source to `ml+kev_floor` only if it raises the result. KEV is a runtime rules fact, not a feature. KEV and EPSS remain excluded from the frozen model feature list.
* **Decision rationale:** The recorded test result remains XGBoost PR-AUC `0.0114` vs CVSS `0.0117 +/- 0.0018`; recorded XGBoost Validation 2025 reference PR-AUC is `0.0352`. The result does not justify switching the safer default away from the rules matrix. The 320-rule output remains an explicit cross-check in both modes.
* **Conclusion:** Keep `deterministic` as the default. ML mode is explicitly opt-in because the frozen test result does not establish improved prioritization.

### D-034: SHAP-First Factor Explanations
* **Decision:** Pin `shap==0.46.0`, compatible with the installed XGBoost `2.0.3`. Explain the underlying XGBoost estimator from the first calibrated classifier using `shap.TreeExplainer(estimator).shap_values(feature_matrix)`, rank by absolute contribution, and display the top three factors. If SHAP is unavailable or fails, use `estimator.get_booster().predict(DMatrix(feature_matrix, feature_names=features), pred_contribs=True)`; if that also fails, expose explanations as unavailable without failing scoring.

### D-035: Recorded Model Splits and Offline Comparison Gap
* **Decision:** `docs/results/` is read-only. Report only recorded metrics and split labels: XGBoost Test 2026 and Validation 2025; Logistic Regression Validation 2025; Random Forest not available. Do not retrain, evaluate any model on the test set, or add results to the frozen result files in this change.
* **Evidence:** `docs/results/p5/p5_console.log` records calibrated XGBoost Test 2026 PR-AUC `0.0114` and Validation 2025 reference `0.0352`. `docs/results/pipeline_output.txt` records Logistic Regression Validation 2025 ablations and XGBoost Validation 2025 ablations; it contains no Random Forest evaluation. `docs/ML_GAPS.md` lists validation-only artifacts Ashley must produce offline for a comparable three-family assessment and explains why it is outside this change.

### D-036: Owner-Only Migration Service and PostgreSQL Test Boundary
* **Decision:** Supersede D-030's backend-startup migration path. `migrate` is a one-shot owner-credentialed Compose service that runs `alembic upgrade head`; the backend waits for successful completion and receives only the app-role `DATABASE_URL`, never `MIGRATION_DATABASE_URL`, `POSTGRES_USER`, or `POSTGRES_PASSWORD`. `docker-entrypoint.sh` no longer runs Alembic. `setup_dev.ps1` runs the service before app-role initialization.
* **Migration:** Revision `0004_final_priority` adds non-null `final_priority` and `priority_source`, backfills from the latest deterministic score or derives the deterministic tier from the finding and asset inputs when score history is absent, and indexes `final_priority`. It reasserts app-role DML grants for all application tables and sequences, revokes all access to `alembic_version`, and revokes audit UPDATE/DELETE/TRUNCATE/REFERENCES/TRIGGER privileges. The application role retains only SELECT/INSERT on audit logs; integration tests verify both final-priority column access and prohibited app-role DDL/audit mutation.
* **Testing:** All application/test fixtures require PostgreSQL and use disposable schemas. The isolated verification project uses throwaway credentials; no SQLite application database, user database, frozen artifact/configuration, or `docs/results` content is to be modified.

### D-037: Isolated Priority-Mode Verification Results
* **Synthetic distribution:** The actual synthetic demo records produced `Critical: 1, Low: 1` in both `deterministic` and `ml_asset` modes. In this seed, ML is unavailable without NVD enrichment, so `ml_asset` correctly falls back to the rules tier.
* **Real-CVE scan:** In `ml_asset` mode, CVE-2021-44228 on an Internet-facing criticality-5 asset returned ML likelihood `0.00022056240413803607`, `ml_priority=Low`, rule-matrix cross-check `Critical`, `final_priority=High`, and `priority_source=ml+kev_floor`. This confirms KEV remains a post-model rules floor rather than an ML feature.
* **Verification:** On isolated PostgreSQL, the full suite passed `487 passed, 1 skipped`; focused priority-migration and app-role grant tests passed. The one skip is the test-service prepared-dataset test; the API smoke separately mounted the prepared catalog read-only. Dashboard, findings queue, recorded model results, CSV/PDF reports, backend docs, and frontend returned HTTP 200. Frontend typecheck/lint/build/audit, Compose base/local configs, setup script syntax, and `git diff --check` passed; `npm audit` reported zero vulnerabilities.
* **Credential boundary:** Backend environment inspection listed names only and confirmed the absence of `MIGRATION_DATABASE_URL`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_APP_USER`, and `POSTGRES_APP_PASSWORD`. Running `alembic upgrade head` inside the app-role backend exited 1 with a PostgreSQL permission-denied error. The owner-only migration service completed successfully before backend startup.
* **Runtime limitation:** A fresh backend image build could not be verified because package-index access failed. SHAP `0.46.0`, compatible with XGBoost `2.0.3`, imported and generated the measured real-model factors using temporary verification-only runtime dependencies; no frozen model/configuration or evaluation output was changed.

### D-038: Proposed ML-Asset Default and CVE Catalog
* **Decision:** Follow the requested proposal and set `ml_asset` as the default while keeping `deterministic` selectable. This does not change or conceal the recorded negative test evaluation (PR-AUC `0.0114` vs CVSS `0.0117`); keep that note and the 320-rule cross-check visible so demos distinguish the active mode from comparative evidence.
* **CVE lookup:** Replace per-request scans of the prepared CSV with an owner-created `cve_catalog` reference table and app-role SELECT-only access. The prepared CSV remains a read-only, explicit input to the manual `scripts/load_cve_catalog.py` loader; it is not mounted into the backend or loaded automatically. Catalog misses use the live provider and report unavailability explicitly if it also fails.
* **Host baseline:** Before changes, a single `CVE-1999-0095` lookup measured 19.181 ms cold and 0.014 ms warm (cached), with 37,808 bytes peak traced Python allocations. This CVE was found early in the CSV; the direct code path nevertheless streams the file from its beginning on every uncached lookup. Process peak RSS is unverified because this measurement captured traced Python allocations, not the process working set.
* **Distribution evidence:** `docs/priority_distribution.txt` records the fixed-seed, 40-CVE/80-asset-scenario output: rule matrix `Critical 21 / High 28 / Medium 17 / Low 14`; `ml_asset` `Critical 0 / High 40 / Medium 0 / Low 40`; 46/80 tiers differ and the KEV floor raises 40/80. Host SHAP was not installed, so inference used the successful native XGBoost `pred_contribs` fallback.
* **Container verification:** The manual loader inserted 384,522 catalog rows in 1,975.01 seconds. In the app container, the first lookup including connection setup took 277.58 ms and the pooled repeat took 11.95 ms. The full isolated PostgreSQL suite passed `490 passed, 0 skipped, 107 warnings` in 1,932.85 seconds. The ML-targeted tests passed `12 passed, 7 warnings`.
* **Build and smoke:** The no-cache backend/frontend image build completed; image sizes were 1,812,586,027 and 1,072,911,921 bytes. `pip check` found no broken requirements; installed versions were SHAP 0.46.0, numba 0.60.0, llvmlite 0.43.0, tqdm 4.66.5, slicer 0.0.8, cloudpickle 3.1.2, and XGBoost 2.0.3. `/token`, `/me`, asset creation, the CVE-2021-44228 scan, findings, analytics, audit, CSV/PDF reports, model results, and frontend returned HTTP 200; PDF output began `%PDF`. The post-fix scan returned rule tier Critical, final tier High, and `ml+kev_floor`; the backend was healthy before and after the 68.12-second scan, with successful health probes. SHAP factors were returned and no native-fallback warning was logged.
* **Boundary and remaining checks:** The backend had no owner-credential environment variable names, and app-role `alembic upgrade head` exited 1 with permission denied. Frontend typecheck, build, and audit passed (`0 vulnerabilities`); targeted ESLint passed after correcting the mode-fetch effect, but a final full lint rerun is unverified. Manual visual UI verification remains unverified. The 15-second backend healthcheck timeout provides margin over the measured Python import plus HTTP probe time.

### D-039: Startup ML Warm-up and First-Scan Latency
* **Baseline:** With the existing image and a synthetic Log4Shell catalog record, three consecutive scans took 60.345 s, 0.699 s, and 0.481 s; health remained healthy for all requests. A fresh-process profile measured artifact load/validation at 51.875 s and first explanation at 6.898 s.
* **Decision:** Artifact loading is the dominant delay, not SHAP. Load the frozen model and TF-IDF transformer, then run one dummy prediction and explanation from a daemon startup thread. Keep SHAP as the primary explanation with native XGBoost contributions as the existing fallback; do not add a numba cache override or change the explanation path based on this profile.
* **Visibility and defaults:** Emit artifact, explanation, catalog, and persistence timings through DEBUG logs. Use deterministic as the unset priority mode in application and Compose defaults; `PRIORITY_MODE=ml_asset` remains the explicit opt-in.
* **After:** The startup warm-up completed in 44.581 s; the backend stayed healthy and passed health probes while it ran. Once warm, three consecutive scans took 0.917 s, 0.372 s, and 0.973 s, with health healthy before and after each request. The first warmed scan's catalog lookup was 45.879 ms, inference 466.706 ms (SHAP 383.283 ms), and finding/score/audit persistence 152.954 ms.
* **Validation:** DEBUG logs measured model joblib load at 6.515 s, TF-IDF load at 20.741 s, and full artifact validation/load at 38.803 s. Targeted startup warm-up tests passed (`3 passed`); no full-suite, frontend, lint, or type-check commands were run.

### D-040: Logistic Regression Training-Only CV Run
* **Decision:** Preserve the 2026-11-14 Validation 2025 comparison as the historical fixed-parameter Logistic Regression result. Record the tuned Logistic Regression in a separate 2026-11-15 results folder and model artifact; do not overwrite existing models or the historical run.
* **Protocol:** Tune `C` over `[0.01, 0.1, 1, 10, 100]` and `class_weight` over `[None, "balanced"]` using 3-fold stratified CV on training rows only, average-precision scoring, seed 42, and `liblinear`. Fit encoders and TF-IDF on training rows; select the F1 threshold from out-of-fold training probabilities before loading Validation 2025 for the final evaluation. Do not open the 2026 test split.
* **Comparison:** Reuse the prior Random Forest, frozen XGBoost, CVSS-only, and EPSS results without retraining. The XGBoost sigmoid calibrator was historically fitted on Validation 2025 and remains a disclosed frozen-artifact exception; proposal requirement (g) remains PARTIAL.
* **Result:** Selected `C=100`, `class_weight=None`, with mean 3-fold CV average precision `0.062506`. On Validation 2025, tuned Logistic Regression scored PR-AUC `0.021292`, precision `0.041096`, recall `0.047619`, F1 `0.044118`, and ROC-AUC `0.845647`; fixed Logistic Regression scored `0.020851`, `0.032967`, `0.047619`, `0.038961`, and `0.854879`, respectively. This is a validation comparison, not a test/generalization claim.
* **Evidence:** `docs/results_offline/2026-11-15/val2025_comparison.md` records all ten candidate CV scores, selected parameters, the fixed-versus-tuned LR Validation 2025 metrics, complete reused model metrics, charts, and hashes. The corresponding historical record remains under `docs/results_offline/2026-11-14/`.

### D-041: Catalog-First CVE Enrichment and EPSS Percentile
* **Decision:** Enrich scans and CSV imports from `CVECatalog` first, using its CVSS, vector, CWE, description, publication date, EPSS percentile, and KEV status. Request live intelligence only to fill catalog fields that are missing, or when the CVE is absent from the catalog.
* Only missing CVSS score, EPSS percentile, or description fields trigger live fallback.
* **Scoring:** Keep the FIRST EPSS probability as `epss` and expose its percentile separately as `epss_percentile`; the rules thresholds and rationale use the percentile. A finding is known-exploited when the manual flag or catalog KEV flag is true.
* **Catalog misses:** Preserve live-provider fallback and existing failure responses. A CVE missing from the catalog remains non-KEV unless the manual flag is set; an unavailable live lookup remains an explicit failure.

### D-042: Sparse Train/Serve Feature Semantics
* **Decision:** Preserve the frozen XGBoost model's sparse feature semantics at inference. The serving feature row is CSR so zero-valued features remain unstored/missing, matching the Validation 2025 training matrix. Keep the existing risk thresholds unchanged.
* **Evidence:** On the 2,126-row Validation 2025 sample, reference and serving feature columns matched. Dense predictions had mean absolute difference `0.003077459064`, maximum difference `0.08256213616`, Spearman `-0.35120987`, and 2,125 rows over `1e-6`; CSR predictions matched all saved scores exactly (maximum difference `0`, Spearman `1.0`, zero rows over `1e-6`).
* **Tier check:** After the fix, combined Internet/criticality-5, Internal/criticality-2, and Internal/criticality-3 shares were Critical `1.0008%`, High `9.0519%`, Medium `40.5180%`, and Low `49.4293%`; each is within 3 percentage points of the `1/9/40/50` reference.
* **Disclosed parsing limitation:** The `CVSS_VECTOR_PATTERNS` patterns for `C` and `I` are unanchored: the required probe matched `C=L` from `AC:L` and `I=N` from `UI:N`, rather than the later `C:H` and `I:H`. The repository's `ml/run_pipeline_final.py` writer uses patterns for AV, AC, PR, and UI only, so it does not define the full runtime pattern set. The C/I explanation labels are therefore neutral about impact and describe only the component values as encoded by the frozen model.

### D-043: ML Asset Default and Evidence Visibility
* **Decision:** Make `ml_asset` the unset runtime and application Compose default, while keeping `deterministic` selectable. Keep the PostgreSQL test service's explicit deterministic default. Display the final priority and source beside ML likelihood/tier and the rule-matrix tier on successful scan results and in finding details.
* **Rationale:** Aligns the default with proposal steps 2 and 3 and objective 3 by making per-CVE exploit likelihood combined with asset exposure and criticality the operational priority. This is a proposal-alignment decision, not a claim that the model outperforms CVSS.
* **Documented deviation:** Retain the rules-layer High floor for known-exploited findings in `ml_asset` mode. The proposal's KEV behavior is not implemented exactly; the floor remains post-prediction, is shown in the evidence, and is disclosed in the UI and documentation.
* **Evidence and safeguards:** The frozen 2026 Test result remains negative (XGBoost PR-AUC `0.0114` vs CVSS `0.0117`). Label the model experimental and keep the deterministic option and rule cross-check visible. D-042 records the CSR train/serve parity fix and the CVSS C/I parsing limitation; neither changes the frozen model or test result.
* **Conclusion:** ml_asset is the default, with a documented deviation from the proposal: the rules-layer High floor remains for known-exploited findings. The model did not beat CVSS on the frozen 2026 test; deterministic remains selectable.

### D-044: Guard Legacy Scripts and Restrict Distribution Sampling
* **Decision:** Guard the root SQLite-era seed, initialization, deduplication, administrator-update and role-update scripts, and redirect supported workflows to PostgreSQL/backend alternatives. Make the priority distribution sampler use only Validation 2025 by default; require `--allow-test-period` for samples from 2026 or later.
* **Rationale:** Prevent destructive or schema-incompatible legacy scripts from being run accidentally and keep default distribution diagnostics out of the frozen test period.

### D-045: Exact Finding Audit Trails
* **Decision:** Match finding audit records with exact identifier boundaries, query only the newest matching rows plus the newest matching IMPORT row, and re-check SQL matches before returning them.
* **Rationale:** Prevent prefix collisions such as finding 1 matching finding 10 while avoiding loading every IMPORT audit row into application memory.

### D-046: SQL Findings and Dashboard Queries
* **Decision:** Filter, sort, count and paginate the findings list in SQL using the latest score per finding; restrict dashboard audit actions and read only each finding's latest score.
* **Evidence:** Added a test-only old-algorithm reference comparison across sorting, filtering, literal wildcard characters, counts and pagination. The database-backed equivalence and dashboard tests were not run in this environment.

### D-047: Report Ordering and NVD Resilience
* **Decision:** Sort unscored report findings after scored findings for EPSS order, support the optional `NVD_API_KEY`, and retry one NVD 429/503 response after two seconds without synthesizing scores on failure.
* **Evidence:** Mocked pure-Python threat-intel tests passed; the database-backed report ordering test was written but not run.

### D-048: Draft Local TLS Overlay
* **Decision:** Add a Caddy 2 `docker-compose.tls.yml` overlay for HTTPS on localhost, with the frontend API build argument and backend CORS origin set for the proxy.
* **Validation:** Compose syntax passed `docker compose config --quiet`; Caddy runtime, browser trust and production TLS behavior remain unvalidated.

### D-049: Framework and Library Upgrades
* **Decision:** Pin FastAPI 0.165.0, Starlette 1.10.0, Requests 2.34.2, Certifi 2026.11.20 and pytest 9.2.0; add PyJWT 2.15.1, annotated-doc 0.0.7, opentelemetry-api 1.45.2 and Pygments 2.21.0. Replace python-jose with PyJWT, removing ecdsa, rsa and pyasn1 and their advisories. Drop the unused SHAP-era packages cloudpickle, numba, llvmlite and slicer.
* **Compatibility:** Deliberately keep scikit-learn 1.4.1.post1 because the frozen model and TF-IDF artifacts are pickles built with it. Advisory PYSEC-2024-110 concerns stop-word data exposure in TfidfVectorizer; the bundled vectorizer contains only public training text.

### D-050: Runtime KEV Status and Training Label
* **Decision:** Keep the `CVECatalog.in_kev` column as the D-007 training label. For `/cves` lookups, catalog search, and findings, use a non-empty `kev_date_added` to determine runtime KEV membership; a catalog record without that date is not a runtime KEV. Preserve live-provider KEV status when no catalog record exists.
* **Rationale:** D-007 represents whether KEV addition occurred within 30 days of publication, while runtime KEV status represents current catalog membership. These are distinct values and must not be conflated.
