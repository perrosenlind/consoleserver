-- 0002_device_name_source (sqlite): add devices.name_source ('auto' = name derived from
-- the fingerprinted hostname and may follow it, 'user' = chosen by a user).
-- Existing devices whose name equals their fingerprinted hostname were auto-created
-- (or are indistinguishable from it) and become 'auto'; all others are 'user'.

ALTER TABLE devices ADD COLUMN name_source TEXT NOT NULL DEFAULT 'user';
UPDATE devices SET name_source = 'auto' WHERE name = json_extract(inventory, '$.hostname.value') AND json_extract(inventory, '$.hostname.source') = 'fingerprint';
