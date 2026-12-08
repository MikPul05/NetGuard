CREATE TABLE IF NOT EXISTS detection_config (
    id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    config_data JSONB NOT NULL,
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    updated_by VARCHAR(100)
);

INSERT INTO detection_config (id, config_data, updated_by)
VALUES (1, '{
  "window_seconds": 10,
  "port_scan_threshold": 20,
  "dos_packet_rate_threshold": 1000,
  "brute_force_attempts_threshold": 10,
  "z_score_threshold": 3.0
}'::jsonb, 'system')
ON CONFLICT (id) DO NOTHING;
