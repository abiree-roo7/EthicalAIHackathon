# Ethical AI Hackathon — HK 2026 Phase 1

## Phase 1 verification branch

The working submission is [HK2026_ethical-ai](HK2026_ethical-ai/). Start with the [French jury guide](JURY.md) and [measured evidence](HK2026_ethical-ai/PREUVES.md). The original planning notes follow below. Development-only files and older load reports are in [development](development/).

From the repository root in Windows CMD with the kit images available, run the following on the local DEV stack. The first command preserves existing volumes, starts the services, writes the eight synthetic cases and checks the public contracts. The second also checks the evidence checklist.

```cmd
python phase1_check.py --start --corpus
python phase1_check.py --final
```

The live public validator passed all 11 checks. The final evidence checklist remains open. The measured short run reached 4,735 events per second on two CPUs and missed the Phase 1 latency and throughput targets.

Build **Chronique de confiance**, a local system that turns signed batches of synthetic logs into verifiable forensic evidence. It must remove secrets before storage, survive archive failures, and erase a person's readable data by destroying their encryption key while preserving the evidence chain. Phase 1 runs for **14 h 30**. The top five teams advance.

The [official subject](Phase%201%20HK_2026/SUJET.md), [competition rules](Phase%201%20HK_2026/REGLEMENT.md), and [kit guide](Phase%201%20HK_2026/KIT/README.md) govern the submission. The work split, module layout, and storage design below are the proposed team plan.

## What you need to provide

- **Team details.** Confirm a team slug, 3–5 eligible engineering or master's students, one captain, and an owner for each workstream below. The captain is the official contact and submits once for the team.
- **Development setup.** Make sure the team has Python, Docker with Compose, enough disk space for the kit images, and access to the organizer's offline image bundle. Run the kit doctor. Record the organizer's deadline, deposit location, and separate channel for the SHA-256 fingerprint at kickoff.
- **Working team folder.** Generate `HK2026_<team>` from the starter kit, implement the missing routes and workers, and validate the system on a fresh offline install. Use synthetic data and the local development credentials for team testing. Read the judge's configuration from the existing `HK_*` variables.
- **Submission evidence.** Complete the generated team's `README.md` and `PREUVES.md` with measured results. Declare all programming assistants used, including AI assistance on this README, plus reused code and added dependencies with their licenses. The captain deposits the ZIP, sends its SHA-256 separately before the deadline, and verifies the fingerprint in the acknowledgment.

## What the team must build

The kit supplies Docker Compose, TimescaleDB and its initial schema, three MinIO nodes, Grafana dashboards, monitoring exporters, vendored Python wheels, `hklib.py`, and working `/health` and `/metrics` endpoints. Implement the following on top of that base.

| Area | Required behavior |
| --- | --- |
| Ingestion | `POST /ingest/batch` applies checks in order: schema and 1–500 events (422), server-side proof of work on the announced hash (429), canonical payload hash (422), trusted key fingerprint (403), ECDSA signature (403), timestamp strictly within 120 seconds (422), and persistent replay protection (409). Return 202 after durable acceptance. The one-second sliding window includes the current batch. Require 6 leading zero bits up to 20,000 received events and 8 above that. A rejected batch produces only a minimal pseudonymized entry in `rejections` and rejection telemetry. |
| Privacy and storage | Keep only security-relevant fields, replace source IP, destination IP, subject and actor with HMAC pseudonyms in indexes, redact secrets before any persistence, and encrypt archived personal data with a per-subject key wrapped by `HK_MASTER_KEY`. Store cleaned rows in TimescaleDB for 24 hours. Write identical archive bytes to versioned N1 and WORM N2/N3, with manifests on N2/N3 and 365-day retention. Meet the 5-second replication target with all nodes available. Implement `GET /storage/status`. |
| Evidence and recovery | Build Merkle leaves from the original canonical events in order, hash the exact stored archive bytes separately, and write one serialized custody-chain entry per accepted batch. Verify recent N1 objects against an independent expected hash from custody or N2. Check every 10 seconds or less, detect corruption within 15 seconds, audit it and restore N1 automatically from verified N2 bytes. Keep ingesting without 5xx during an N2 outage and backfill and verify N2 within two minutes of its return. Implement `GET /integrity/status` and jury-token-protected `POST /integrity/verify`. |
| Forensics and audit | `GET /forensics/search` accepts a log ID, batch ID, pseudonymized IP, or hash. Require investigator role, a nonempty case ID, and a 20–300 character reason. Return masked results by default with Merkle proofs and custody history, at most 100 per page and within 2 seconds. Require both approvals to decrypt. Enforce and document an export limit. Chain audit entries for searches, denials, decryption, exports and erasures, and expose filtered, paginated results through investigator-only `GET /audit/access`. |
| Crypto-erasure | Protect `POST /privacy/erase/{subject_id}` with the jury token and both approvals. Destroy the wrapped subject key, record its destruction timestamp and a pseudonymized erasure proof, and keep the immutable objects and evidence chains intact. Ensure erased data stays unreadable across every replica and approval combination. `GET /privacy/status/{subject_id}` exposes only erasure status. |
| Observability and packaging | Expose all 14 required and 15 dashboard metrics. The kit already feeds six dashboard metrics, and the team feeds the other nine. Use the existing contracts and service labels. Confirm the War Room, jury summary, and scenarios A, B, C, D, F and G have real measurements. Preserve the supplied jury dashboards. |

The exact payload and response schemas and metric names are in [KIT/contracts](Phase%201%20HK_2026/KIT/contracts/).

## Python stack

| Component | Choice |
| --- | --- |
| API and workers | **Python 3.12**, FastAPI, Uvicorn, and the kit's schema validation, models and utilities |
| Hot storage and durable worker state | TimescaleDB/PostgreSQL with psycopg 3 and connection pooling |
| Archive storage | MinIO Python SDK using the kit's three existing services |
| Cryptography | Kit `hklib.py` for canonical JSON, signature verification, PoW, Merkle, HMAC and custody hashing. Vendored `cryptography` for authenticated encryption such as AES-GCM |
| Observability and runtime | `prometheus-client`, Prometheus, Grafana, existing exporters, Docker Compose |
| Verification | Public corpus, official test vectors, supplied generator and validator, plus focused integration checks on the team's local stack |

Keep the supplied Compose services within 4 vCPU and 6 GiB total. Publish only API and Grafana, retain the `hk2026.role` labels and persistent volumes, and use vendored Linux wheels for any Python dependency. Build and start with the preloaded kit images so the jury can run everything without a network connection or manual setup.

## Proposed architecture and SOLID boundaries

Use one Python application with explicit modules. Keep the background jobs in the same application initially, using a single gateway process and bounded worker concurrency. This keeps the PoW window shared by all requests and fits the supplied deployment. Measure before changing the deployment model.

```text
HTTP routes
  ├─ Ingest → validation → privacy processing → PostgreSQL transaction
  │                                          ├─ cleaned hot rows + custody
  │                                          └─ durable replication jobs
  ├─ Forensics / privacy → access policy → evidence and subject keys → audit
  └─ Status / metrics → storage, integrity and telemetry

Background jobs
  ├─ Replication → exact sanitized archive bytes → N1 / N2 / N3
  └─ Integrity → custody / N2 expected hash → verify N1 → restore from N2
```

| Module in `api/app/` | Responsibility |
| --- | --- |
| `main.py`, `routes/` | Wire settings, clients, routes and worker lifecycle. Translate use-case results to HTTP and apply the supplied contracts. |
| `domain/` | Pure validation, PoW policy, redaction, access decisions and evidence rules. Reuse `hklib.py`. |
| `services/` | Coordinate ingestion, forensic search, erasure, replication and integrity verification. |
| `adapters/` | PostgreSQL transactions, MinIO reads and writes, subject-key storage and Prometheus instrumentation. |
| `db/migrations/` at team root | Add worker state and any missing indexes or constraints in a numbered SQL migration. Preserve existing tables and columns used by the jury. |

Apply **single responsibility** through these module boundaries. Keep redaction rules extensible through small functions with the same input and output shape (**open/closed**). Storage adapters and test doubles should honor identical semantics for missing data, idempotent writes and transient failures (**Liskov substitution**). Give each service only the operations it needs, such as archive reads, archive writes or subject-key access (**interface segregation**). Inject those interfaces at startup so application logic stays independent of MinIO, psycopg and FastAPI (**dependency inversion**).

### Decisions that affect correctness

- Validate first, then commit replay protection, bulk-inserted hot rows, one custody entry, and the replication jobs together. Serialize custody and audit appends independently in PostgreSQL. Return 202 after the acceptance transaction commits. Keep raw input out of worker jobs, HTTP access logs and error payloads.
- Serialize and hash the sanitized archive once. Store those exact bytes durably for retry, with independent progress for each node. Confirm the expected digest before considering a copy complete. Keep the bytes available through outages, release staging data after verification, and preserve the evidence metadata needed after hot rows expire.
- Coordinate ingestion and erasure when acquiring a subject key. Persist the destruction marker so a retry or later event cannot recreate a key for an erased subject. Keep unwrapped keys short-lived and ensure forensic reads honor completed erasures.
- Store enough proof material to serve forensic lookups after hot rows expire. Use stable identifiers and pseudonyms for lookup, with original-event Merkle material kept separate from archived ciphertext. Choose a concrete export budget and verify that repeated pagination cannot bypass it.

## Work split and schedule

| Owner | Deliverable | Integration point |
| --- | --- | --- |
| A — Ingestion | Ordered validation, load window, replay, durable acceptance, rejection metrics | B and C agree with A on the acceptance transaction and archive payload |
| B — Privacy and evidence | Redaction, pseudonyms, subject encryption, Merkle and custody | Give C exact archive bytes plus hash and D the proof and subject-key operations |
| C — Storage and recovery | Replication, storage status, integrity scan and repair, N2 catch-up | Consume the durable jobs and share incident auditing with D |
| D — Forensics and erasure | Search, approvals, export limits, audit chain, erasure and status | Agree with B on key destruction and with C on audit append behavior |
| E — Integration and submission | Offline build, metrics, Grafana, validation, load measurement and evidence collection | Every owner supplies checks and evidence. The captain owns delivery. |

For **3 people**, assign A, B+D, and C+E. For **4**, assign A–D and distribute E across all four, with the captain coordinating. For **5**, use one owner per row.

| Elapsed time | Team checkpoint |
| --- | --- |
| 0–1 h | Generate the team folder, boot the stack, confirm health and agree on API and transaction contracts. |
| 1–4 h 30 | Develop in parallel. Get one valid batch durably accepted and verify rejection order and replay. |
| 4 h 30–8 h | Integrate sanitization, Merkle and custody, all archive copies, and one masked forensic lookup. |
| 8–11 h | Verify automatic repair, N2 outage and recovery, dual approval, audit chaining and crypto-erasure end to end. |
| 11–13 h | Measure load and inspect all six jury scenarios. Fix failures and gather commands, outputs, SQL results or screenshots for `PREUVES.md`. |
| 13–14 h 30 | Run final checks, create the ZIP, test a fresh offline extraction, and submit with time for acknowledgment. |

## Start and verify

Run from the repository root. Replace `myteam` with your slug.

```bash
cd "Phase 1 HK_2026"
python KIT/scripts/doctor.py
python KIT/scripts/creer-equipe.py --team myteam
python KIT/scripts/preflight-submission.py ../HK2026_myteam --stage start
cd ../HK2026_myteam
docker compose build --pull=false
docker compose up -d --pull never
```

Before submitting, verify 60 seconds at **15,000 events/s** with no HTTP 500 or lost legitimate batches and server ingestion **p99 ≤ 50 ms**. Check that during the jury's peak scenario of up to **50,000 events/s**, proof of work adapts, invalid PoW returns 429, and `/health` responds in under one second. Check persisted state directly in TimescaleDB and MinIO. Use freshly generated timestamps for freshness checks.

Run these commands from `Phase 1 HK_2026/` with the team stack running. Adjust the validator URL if you changed the host port.

```bash
python KIT/validator-public/validate.py --submission ../HK2026_myteam --base-url http://localhost:19443
python KIT/scripts/preflight-submission.py ../HK2026_myteam --stage final
python KIT/scripts/remettre.py ../HK2026_myteam
```

Both checks must pass. Complete the generated team README and every item in `PREUVES.md`, and check that the ZIP excludes `.env`, virtual environments, runtime data and private keys. Extract the ZIP into a clean directory on a machine with the kit images preloaded. With network access cut, run the same Compose build and start commands and confirm that `/health` reports `healthy` within **5 minutes**. The captain submits that tested ZIP and the separately generated `.sha256` fingerprint.
