// Package vendorprofiles embeds the built-in, data-driven vendor profiles
// (YAML) and their JSON Schemas. The loader lives in internal/app/vendor.
//
// Layout:
//
//	manifest.yaml             version of the profile set (update bundles add sha256 per file + signature)
//	common.yaml               cross-vendor search synonyms and highlight rules
//	schema/*.schema.json      JSON Schema (2020-12 subset) per file kind
//	<vendor>/profile.yaml     identity, platforms, fingerprint rules, probes
//	<vendor>/cli-library.yaml offline command library
//	<vendor>/risk.yaml        risk + redaction rules (with positive/negative examples)
//	<vendor>/highlight.yaml   terminal highlight rules (JS-portable regex)
//	<vendor>/capture.yaml     config capture / deploy procedures
package vendorprofiles

import "embed"

// FS holds the built-in profile set.
//
//go:embed manifest.yaml common.yaml schema/*.json */*.yaml
var FS embed.FS
