package contracts

import "testing"

func TestRoleRankAndAtLeast(t *testing.T) {
	cases := []struct {
		r, min Role
		want   bool
	}{
		{RoleAdmin, RoleViewer, true},
		{RoleAdmin, RoleAdmin, true},
		{RoleOperator, RoleAdmin, false},
		{RoleOperator, RoleOperator, true},
		{RoleViewer, RoleOperator, false},
		{Role(""), RoleViewer, false},
		{Role("root"), RoleViewer, false},
	}
	for _, c := range cases {
		if got := c.r.AtLeast(c.min); got != c.want {
			t.Errorf("%q.AtLeast(%q) = %v", c.r, c.min, got)
		}
	}
	if Role("x").Rank() != 0 || RoleViewer.Rank() >= RoleOperator.Rank() || RoleOperator.Rank() >= RoleAdmin.Rank() {
		t.Fatal("rank order")
	}
}
