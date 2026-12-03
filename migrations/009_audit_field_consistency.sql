ALTER TABLE audit_events DROP CONSTRAINT audit_chain_fields;
ALTER TABLE audit_events ADD CONSTRAINT audit_chain_fields CHECK((chain_seq IS NULL AND previous_hash IS NULL AND event_hash IS NULL) OR (chain_seq IS NOT NULL AND previous_hash IS NOT NULL AND event_hash IS NOT NULL AND chain_seq>0 AND previous_hash ~ '^[a-f0-9]{64}$' AND event_hash ~ '^[a-f0-9]{64}$'));
