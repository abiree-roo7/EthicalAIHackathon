-- Keep staging atomic while taking the custody writer lock last.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'evidence_index'::regclass
               AND conname = 'evidence_index_batch_id_fkey' AND NOT (condeferrable AND condeferred)) THEN
        ALTER TABLE evidence_index
            ALTER CONSTRAINT evidence_index_batch_id_fkey DEFERRABLE INITIALLY DEFERRED;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'archive_stage'::regclass
               AND conname = 'archive_stage_batch_id_fkey' AND NOT (condeferrable AND condeferred)) THEN
        ALTER TABLE archive_stage
            ALTER CONSTRAINT archive_stage_batch_id_fkey DEFERRABLE INITIALLY DEFERRED;
    END IF;
END
$$;
