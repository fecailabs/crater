package match

import "testing"

func TestCompareOrdering(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0},
		{"1.2.0", "1.2", 0},
		{"1.25.3", "1.25.10", -1},
		{"2.0.0", "1.9.9", 1},
		{"1.0.0", "1.0.0-beta", 1},
		{"1.0.0-alpha", "1.0.0-beta", -1},
		{"v1.4", "1.4.0", 0},
		{"1.21.0", "1.20.0", 1},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestInRange(t *testing.T) {
	if !InRange("1.20.0", "1.0.0", "", "", "1.21.0") {
		t.Error("1.20.0 should be within [1.0.0, 1.21.0)")
	}
	if InRange("1.21.0", "1.0.0", "", "", "1.21.0") {
		t.Error("1.21.0 should be excluded by endExcluding 1.21.0")
	}
	if !InRange("1.21.0", "", "", "1.21.0", "") {
		t.Error("1.21.0 should satisfy endIncluding 1.21.0")
	}
	if InRange("0.9.0", "1.0.0", "", "", "") {
		t.Error("0.9.0 is below startIncluding 1.0.0")
	}
	if !InRange("3.0.0", "", "", "", "") {
		t.Error("unbounded range should match any version")
	}
	if InRange("1.0.0", "", "1.0.0", "", "") {
		t.Error("startExcluding 1.0.0 must reject 1.0.0")
	}
}
