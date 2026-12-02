package secret

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestScan(t *testing.T) {
	dir := t.TempDir()
	content := "aws_key = \"AKIA" + "ABCDEFGHIJKLMNOP\"\n" +
		"db_url = \"postgres://admin:hunter2pass@db.internal:5432/prod\"\n" +
		"note = \"just a normal comment, nothing secret here\"\n"
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	issues, err := Scan(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	rules := map[string]bool{"aws-access-key-id": false, "db-connection-string": false}
	for _, i := range issues {
		if _, ok := rules[i.RuleID]; ok {
			rules[i.RuleID] = true
		}
	}
	for id, found := range rules {
		if !found {
			t.Errorf("expected rule %s to fire, got issues: %+v", id, issues)
		}
	}
	if len(issues) != 2 {
		t.Errorf("expected exactly 2 issues (no false positive on the plain comment line), got %d: %+v", len(issues), issues)
	}
}

func TestScan_KeyLabelDoesNotShadowLaterSecretOnSameLine(t *testing.T) {
	// A single-line JSON "KEY": "value" pair (an MCP server's env block,
	// for instance) has the quoted key name itself as an earlier candidate
	// match for the generic pattern than the real secret value -- the key
	// name's low entropy must not cause the line to be skipped entirely.
	dir := t.TempDir()
	content := `{"env": {"OPENAI_API_KEY": "sk-proj-Q7vLm2Xk9RtP4wZb8NcY3hJd6FsG1aKe5UoV0iTq"}}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	issues, err := Scan(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 1 || issues[0].RuleID != "generic-secret-assignment" {
		t.Errorf("expected the secret value to be flagged despite the key label matching first, got %+v", issues)
	}
}

func TestScan_TestFileExclusion(t *testing.T) {
	t.Run("suppresses placeholder secret in a test config file", func(t *testing.T) {
		dir := t.TempDir()
		content := "aws_key = \"AKIA" + "ABCDEFGHIJKLMNOP\"\n" +
			"db_url = \"postgres://admin:hunter2pass@db.internal:5432/prod\"\n"
		if err := os.WriteFile(filepath.Join(dir, "auth.test.yaml"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}

		issues, err := Scan(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(issues) != 0 {
			t.Errorf("expected placeholder secrets in a test file to be suppressed, got %d issues: %+v", len(issues), issues)
		}
	})

	t.Run("still flags a real-looking secret in a test config file", func(t *testing.T) {
		dir := t.TempDir()
		content := "awsKey = \"AKIA" + "J7QZX9K3M2NPLW4B\"\n"
		if err := os.WriteFile(filepath.Join(dir, "auth.test.yaml"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}

		issues, err := Scan(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(issues) != 1 || issues[0].RuleID != "aws-access-key-id" {
			t.Errorf("expected exactly 1 aws-access-key-id issue (real-looking secret must not be suppressed), got %+v", issues)
		}
	})
}

func TestScan_SourceFilesGetPreciseRulesOnly(t *testing.T) {
	dir := t.TempDir()
	content := "awsKey = \"AKIA" + "J7QZX9K3M2NPLW4B\"\n" +
		"password = \"Xk9#mPq2$vLw8nRt\"\n" +
		"$hash = '$2y$10$abcdefghijklmnopqrstuuJ5x0q8Zr4m1Yk6c2nWv3pQ9sT7eLhOa';\n"
	for _, name := range []string{"auth.go", "seed.php", "app.min.js", "auth_test.go", "db.test.ts"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	issues, err := Scan(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, i := range issues {
		got[filepath.Base(i.File)+" "+i.RuleID] = true
	}
	want := []string{"auth.go aws-access-key-id", "auth.go bcrypt-hash", "seed.php aws-access-key-id", "seed.php bcrypt-hash"}
	if len(got) != len(want) {
		t.Errorf("got %v, want %v (no generic keyword rule in source files; minified and test files skipped)", got, want)
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("missing %s in %v", w, got)
		}
	}
}

func TestScan_AWSSecretHeuristicFalsePositives(t *testing.T) {
	dir := t.TempDir()
	content := `"integrity": "sha512-q1awsZ8e9Yk3mPqVfWbGnTuLxR2cJd7hKoNs4aEiU6tB0yFvC5lXgMjQwHrSzA+/abcdefghijklmnopqrstuvwxyzABCDEFGH=="` + "\n" +
		`X-Amz-Signature (aws4_request): Kq9zLm3XvP7wRt2YbN8cJd5HfGs4AeUo1QiWkZxCvBnMlPoIuYtRe3WqAsDfGhJk` + "\n" +
		`aws_secret_access_key = wJalrXUtnFEMI/` + `K7MDENG/bPxRfiCYzEXAMPLEKQ` + "\n" +
		`"hash": "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zAWSQ5x"` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	issues, err := Scan(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 1 || issues[0].Line != 3 {
		t.Errorf("want only the real assignment on line 3, got %+v", issues)
	}
}

func TestIsConfigFile(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{".env", true},
		{".env.production", true},
		{"config.yaml", true},
		{"config.yml", true},
		{"settings.json", true},
		{"Dockerfile", true},
		{"dockerfile", true},
		{".npmrc", true},
		{"id_rsa.pem", true},
		{"server.key", true},
		{"NOTES.md", true},
		{"auth.go", false},
		{"app.py", false},
		{"index.js", false},
		{"README.md", true},
	}
	for _, c := range cases {
		if got := isConfigFile(c.path); got != c.want {
			t.Errorf("isConfigFile(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

func TestIsLikelyTestFile(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"internal/secret/scanner_test.go", true},
		{`internal\secret\scanner_test.go`, true},
		{"foo.spec.ts", true},
		{"foo.test.js", true},
		{"testdata/fixture.json", true},
		{"fixtures/sample.env", true},
		{"__tests__/foo.js", true},
		{"mocks/client.go", true},
		{"internal/latest/foo.go", false},
		{"internal/contest/foo.go", false},
		{"config.py", false},
		{"internal/secret/scanner.go", false},
	}
	for _, c := range cases {
		if got := isLikelyTestFile(c.path); got != c.want {
			t.Errorf("isLikelyTestFile(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

func TestLooksLikePlaceholder(t *testing.T) {
	cases := []struct {
		secret string
		want   bool
	}{
		{"AKIA" + "ABCDEFGHIJKLMNOP", true},
		{"00000000", true},
		{"sk_live_example12345678901234", true},
		{"hunter2pass", true},
		{"AKIA" + "J7QZX9K3M2NPLW4B", false},
	}
	for _, c := range cases {
		if got := looksLikePlaceholder(c.secret); got != c.want {
			t.Errorf("looksLikePlaceholder(%q) = %v, want %v", c.secret, got, c.want)
		}
	}
}

func TestScan_SkipsAWSDocumentationCredentials(t *testing.T) {
	dir := t.TempDir()
	docs := "AWS_ACCESS_KEY_ID=AKIA" + "IOSFODNN7EXAMPLE\n" +
		"aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
	if err := os.WriteFile(filepath.Join(dir, "guide.env"), []byte(docs), 0o644); err != nil {
		t.Fatal(err)
	}
	real := "AWS_ACCESS_KEY_ID=AKIA" + "J7QZX9K3M2NPLW4B\n"
	if err := os.WriteFile(filepath.Join(dir, "prod.env"), []byte(real), 0o644); err != nil {
		t.Fatal(err)
	}

	issues, err := Scan(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 1 || issues[0].RuleID != "aws-access-key-id" || filepath.Base(issues[0].File) != "prod.env" {
		t.Errorf("expected only the real-looking key in prod.env to be flagged, got %+v", issues)
	}
}

func TestScan_DocumentationAndPlaceholdersAreNotSecrets(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"Db.php":       "<?php\n/**\n * Example: mysql://app:" + "S3cr3tPassw0rd@db.internal/app\n */\n$dsn = 'mysql://app:" + "Zq8vRm2Lx@db.internal/app';\n",
		".env.example": "API_KEY=\"Kd8sLq2Xm9VzR4tW\"\n",
		"config.yaml": "api_key: \"your-api-key-here\"\n" +
			"token: \"${GITHUB_TOKEN}\"\n" +
			"secret: \"%env(APP_SECRET)%\"\n" +
			"password: \"completion_tokens\"\n" +
			"api_token: \"Rb7Kx2Qm9Vt4Lz8N\"\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	issues, err := Scan(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, i := range issues {
		got[filepath.Base(i.File)+":"+strconv.Itoa(i.Line)+" "+i.RuleID] = true
	}
	want := []string{"Db.php:5 db-connection-string", "config.yaml:5 generic-secret-assignment"}
	if len(got) != len(want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("missing %s in %v", w, got)
		}
	}
}
