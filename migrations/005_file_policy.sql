ALTER TABLE files ADD COLUMN policy jsonb NOT NULL DEFAULT '{}';
ALTER TABLE knowledge_entries ADD COLUMN policy jsonb NOT NULL DEFAULT '{}';
ALTER TABLE knowledge_entries ADD COLUMN tag_ids uuid[] NOT NULL DEFAULT '{}';
