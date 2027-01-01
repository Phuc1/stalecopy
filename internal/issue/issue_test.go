package issue

import "testing"

func TestCalm(t *testing.T) {
	got := Calm([]Issue{
		{Rule: "a", Severity: Low, File: "x.py", Line: 1, Message: "m"},
		{Rule: "a", Severity: Medium, File: "x.py", Line: 9, Message: "m"},
		{Rule: "b", Severity: High, File: "x.py", Line: 2, Message: "m"},
		{Rule: "a", Severity: High, File: "tests/x.py", Line: 1},
		{Rule: "a", Severity: High, File: "app/test_x.py", Line: 1},
		{Rule: "a", Severity: High, File: "latest/contest.py", Line: 1},
	})
	if len(got) != 5 || got[0].Severity != Medium || got[0].Line != 9 || got[0].Message != "m (and 1 more in this file)" {
		t.Fatalf("%+v", got)
	}
	if got[1].Severity != High || got[2].Severity != Info || got[3].Severity != Info || got[4].Severity != High {
		t.Errorf("%+v", got)
	}
}
