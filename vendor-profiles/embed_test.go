package vendorprofiles

import (
	"io/fs"
	"testing"
)

func TestEmbeddedLayout(t *testing.T) {
	for _, f := range []string{"manifest.yaml", "common.yaml", "schema/profile.schema.json", "fortinet/profile.yaml"} {
		if _, err := fs.Stat(FS, f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	dirs, err := fs.Glob(FS, "*/profile.yaml")
	if err != nil || len(dirs) < 10 {
		t.Fatalf("vendor profiles: %v %v", dirs, err)
	}
}
