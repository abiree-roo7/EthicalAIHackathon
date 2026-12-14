ALTER TABLE custody ADD COLUMN archive_sha256 text;
ALTER TABLE custody ADD COLUMN leaves jsonb NOT NULL DEFAULT '[]';
ALTER TABLE custody ADD COLUMN archive_size bigint NOT NULL DEFAULT 0;
ALTER TABLE custody ALTER COLUMN pow_nonce TYPE numeric;
ALTER TABLE custody ADD COLUMN envelope_id text;

CREATE TABLE archive_stage (
    batch_id uuid PRIMARY KEY REFERENCES custody(batch_id),
    body bytea NOT NULL
);

CREATE TABLE replication_jobs (
    batch_id uuid REFERENCES archive_stage(batch_id) ON DELETE CASCADE,
    node text NOT NULL CHECK (node IN ('n1','n2','n3')),
    queued_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (node, batch_id)
);
CREATE INDEX replication_queue ON replication_jobs (node, queued_at);

CREATE TABLE evidence_index (
    batch_id uuid REFERENCES custody(batch_id),
    leaf_index integer,
    log_id uuid NOT NULL,
    src_ip_pseudo text NOT NULL,
    dst_ip_pseudo text NOT NULL,
    leaf_hash text NOT NULL,
    subject_pseudo text NOT NULL,
    PRIMARY KEY (batch_id, leaf_index)
);
CREATE INDEX evidence_log ON evidence_index (log_id);
CREATE INDEX evidence_src ON evidence_index (src_ip_pseudo);
CREATE INDEX evidence_dst ON evidence_index (dst_ip_pseudo);
CREATE INDEX evidence_leaf ON evidence_index (leaf_hash);
CREATE INDEX custody_payload ON custody (payload_hash);
CREATE INDEX custody_merkle ON custody (merkle_root);
CREATE INDEX custody_archive ON custody (archive_sha256);
CREATE INDEX custody_verification ON custody (last_verified_at NULLS FIRST, seq);
CREATE UNIQUE INDEX open_integrity_incident ON integrity_incidents (batch_id, node) WHERE status = 'open';
CREATE INDEX forensic_budget ON audit_log (case_id, at) WHERE action = 'export' AND result = 'allowed';
CREATE INDEX forensic_global_budget ON audit_log (at) WHERE action = 'export' AND result = 'allowed';
