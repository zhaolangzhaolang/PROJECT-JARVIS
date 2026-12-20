-- Version 012: durable non-secret model-provider configuration snapshots.
CREATE TABLE provider_config_state (
    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    revision INTEGER NOT NULL CHECK (revision >= 0)
);
INSERT INTO provider_config_state(singleton_id, revision) VALUES(1, 0);
CREATE TABLE model_provider_configs (
    provider_id TEXT PRIMARY KEY,
    config_json TEXT NOT NULL CHECK (json_valid(config_json)),
    config_revision INTEGER NOT NULL CHECK (config_revision >= 1)
);
