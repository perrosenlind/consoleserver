// Package storage manages storage targets, per-category routing, health and
// retention for csd-app (requirements §67, §68).
//
// # Targets and mounting
//
// A Target is a place data can live: the local SD card ("local"), a USB stick
// ("usb"), an external SSD ("ssd"), or network storage ("smb" for SMB/CIFS,
// "nfs" for NFS). csd-app never runs mount(8) itself: mounting is delegated to
// a Mounter, which the privileged host agent implements later. Credentials for
// SMB are referenced by CredentialRef (a secrets-vault id) and are never part
// of Options.
//
// # Routing
//
// Each data Category (logs, pcap, firmware, backups, histories, exports,
// uploads, configs) is routed to one target plus a sub-directory. Resolve
// returns the directory a writer should use.
//
// # Retention
//
// Retention is per category (Policy): maximum age, quota, rotate size and
// "purge oldest while disk usage is above N %". The Engine is deterministic:
// files are ordered by modification time, then path, and the clock is
// injected. Plan produces a Report (a dry run); Apply executes a Report and
// emits events. Protected categories are never purged; firmware and uploads
// are always protected regardless of configuration, because user-supplied
// files are not disposable logs (§68).
//
// # SD-card wear notes
//
//   - Health checks are read-only (statfs); they never write probe files, so
//     polling health does not wear the card.
//   - Retention only lists and deletes; it never rewrites files. Run it on a
//     schedule (e.g. hourly), not continuously.
//   - Route high-churn categories (pcap, logs, histories) to a USB stick or SSD
//     when one is present; keep the SD card for the OS, database and firmware.
//   - Writers should coalesce writes (session logs flush every 1 s or 64 KiB,
//     see docs/01-architecture.md §11) and rotate at Policy.RotateSize rather
//     than appending to huge files.
//   - Mount data filesystems with noatime (Target.Options) so reads do not
//     cause metadata writes.
//   - Prefer a quota or PurgeAboveDiskPercent on every disposable category so
//     the card never fills up (a full ext4 card degrades badly).
package storage
