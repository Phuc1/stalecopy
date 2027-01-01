package patch

import (
	"strings"
	"testing"
)

func TestNormalizer(t *testing.T) {
	for _, c := range []struct{ family, in, want string }{
		{"c", "  if (a  ==  b) { // why", "if(a==b){"},
		{"c", "x = 1; /* a */ y = 2;", "x=1;y=2;"},
		{"c", " * text of a comment block", ""},
		{"c", "*ptr = value;", "*ptr=value;"},
		{"c", "  }", ""},
		{"c", "", ""},
		{"js", `u = "http://host/a b";`, `u="http://host/a b";`},
		{"py", "x = foo(1)  # note", "x=foo(1)"},
		{"py", "x = '#fff' + y", "x='#fff'+y"},
		{"c", "#include <zlib.h>", "#include<zlib.h>"},
	} {
		if got := NewNormalizer(c.family).Line(c.in); got != c.want {
			t.Errorf("%s %q: got %q, want %q", c.family, c.in, got, c.want)
		}
	}
	n := NewNormalizer("c")
	if n.Line("before(); /* start") != "before();" || n.Line("hidden();") != "" || n.Line("end */ after();") != "after();" {
		t.Error("block comment over several lines")
	}
}

func TestParse(t *testing.T) {
	const p = `From abc Mon Sep 17 00:00:00 2001
Subject: [PATCH] fix

---
diff --git a/a.c b/a.c
--- a/a.c
+++ b/a.c
@@ -1,4 +1,5 @@ static int work(void)
 first_line(1);
 second_line(2);
+guard_line(3);
 third_line(4);
 fourth_line(5);
@@ -20,2 +21,2 @@
-	same_words(here);
+    same_words(here);
 tail_line();
@@ -40,2 +41,3 @@
 alone();
+check();
 }
diff --git a/tests/a_test.c b/tests/a_test.c
--- a/tests/a_test.c
+++ b/tests/a_test.c
@@ -1,3 +1,4 @@
 one_one();
 two_two();
+new_new();
 three_three();
--
2.43.0
`
	s, err := Parse(strings.NewReader(p), "CVE-1", "x.patch")
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Hunks) != 1 || s.Hunks[0].File != "a.c" || s.Hunks[0].Section != "staticintwork(void)" {
		t.Fatalf("%+v", s.Hunks)
	}
	if s.Unusable != 1 {
		t.Errorf("the hunk with one context line must be counted, got %d", s.Unusable)
	}
	for _, bad := range []string{"", "no diff here\n", "--- a/a.c\n+++ b/a.c\n@@ -1,9 +1,9 @@\n a\n", "--- a/a.c\n+++ b/a.c\n@@ -1,x +1 @@\n a\n", "--- a/a.c\n+++ b/a.c\n@@ -1,3 +1,3 @@\n a\n?b\n c\n"} {
		if _, err := Parse(strings.NewReader(bad), "x", "x"); err == nil {
			t.Errorf("no error for %q", bad)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add("--- a/a.c\n+++ b/a.c\n@@ -1,2 +1,2 @@ x\n-aaa\n+bbb\n ccc\n")
	f.Fuzz(func(_ *testing.T, s string) {
		if sig, err := Parse(strings.NewReader(s), "x", "x"); err == nil && sig == nil {
			panic("nil signature without error")
		}
	})
}
