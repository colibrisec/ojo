package quality

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanDuplicatesFindsRealDuplicateBlock(t *testing.T) {
	block := "func validateUser(u *User) error {\n" +
		"\tif u.Name == \"\" {\n" +
		"\t\treturn errors.New(\"name required\")\n" +
		"\t}\n" +
		"\tif u.Email == \"\" {\n" +
		"\t\treturn errors.New(\"email required\")\n" +
		"\t}\n" +
		"\tif u.Age < 0 {\n" +
		"\t\treturn errors.New(\"age invalid\")\n" +
		"\t}\n" +
		"\treturn nil\n" +
		"}\n"

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\n\n"+block), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.go"), []byte("package b\n\n"+block), 0o644); err != nil {
		t.Fatal(err)
	}

	issues, err := scanDuplicates(dir, DefaultThresholds.DuplicateLines)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 1 || !strings.HasSuffix(issues[0].File, "a.go") || !strings.Contains(issues[0].Message, "b.go:3") {
		t.Fatalf("expected one quality-duplicate-code issue at the first copy naming the second, got %d: %+v", len(issues), issues)
	}
	for _, i := range issues {
		if i.RuleID != "quality-duplicate-code" {
			t.Errorf("unexpected rule id: %s", i.RuleID)
		}
	}
}

func TestScanDuplicatesIgnoresTrivialRepeatedLines(t *testing.T) {
	// Six lines of "}" repeats across two files — same shape as a real
	// duplicate window, but each window's non-whitespace content is well
	// under dupMinChars, so it must not fire.
	trivial := strings.Repeat("}\n", DefaultThresholds.DuplicateLines+2)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(trivial), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.go"), []byte(trivial), 0o644); err != nil {
		t.Fatal(err)
	}

	issues, err := scanDuplicates(dir, DefaultThresholds.DuplicateLines)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 0 {
		t.Errorf("expected no issues for trivial repeated lines, got %d: %+v", len(issues), issues)
	}
}

func TestScanDuplicatesNoFalsePositiveOnDistinctFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\n\nfunc F() int {\n\treturn 1\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.go"), []byte("package b\n\nfunc G() int {\n\treturn 2\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	issues, err := scanDuplicates(dir, DefaultThresholds.DuplicateLines)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 0 {
		t.Errorf("expected no issues for distinct short files, got %d: %+v", len(issues), issues)
	}
}

func TestScanDuplicatesHonoursWindow(t *testing.T) {
	block := "alpha := computeSomething(1)\nbeta := computeSomething(2)\ngamma := computeSomething(3)\ndelta := computeSomething(4)\n"
	dir := t.TempDir()
	for _, name := range []string{"a.go", "b.go"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(block), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if issues, err := scanDuplicates(dir, DefaultThresholds.DuplicateLines); err != nil || len(issues) != 0 {
		t.Errorf("a 4-line block should be below the default window, got %v, %+v", err, issues)
	}
	issues, err := scanDuplicates(dir, 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 1 {
		t.Errorf("expected the duplicate reported once with a 4-line window, got %+v", issues)
	}
}

// fixtureThresholds are the defaults with the 50-line function limit the
// per-language fixtures were written against.
var fixtureThresholds = func() Thresholds {
	th := DefaultThresholds
	th.FunctionLines = 50
	return th
}()

func TestScanDuplicatesReportsLongBlockOnce(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&b, "result%d := transform(input%d, options.Value%d)\n", i, i, i)
	}
	dir := t.TempDir()
	for _, name := range []string{"a.go", "b.go", "c.go"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	issues, err := scanDuplicates(dir, DefaultThresholds.DuplicateLines)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 1 || !strings.Contains(issues[0].Message, "lines 1-40 (40 lines)") || !strings.Contains(issues[0].Message, "b.go:1") || !strings.Contains(issues[0].Message, "c.go:1") {
		t.Fatalf("want one finding for the whole 40-line block in three files, got %+v", issues)
	}
}
