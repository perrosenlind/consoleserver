-- 0002_device_name_source (postgres): see the sqlite variant.

ALTER TABLE devices ADD COLUMN name_source TEXT NOT NULL DEFAULT 'user';
UPDATE devices SET name_source = 'auto' WHERE name = (inventory::json -> 'hostname' ->> 'value') AND (inventory::json -> 'hostname' ->> 'source') = 'fingerprint';
