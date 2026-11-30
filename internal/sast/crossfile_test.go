package sast

import (
	"os"
	"path/filepath"
	"testing"
)

// TestCrossFileTaint checks that request data passed to a function defined
// in another file seeds that function's parameter, so the sink fires at its
// real location.
func TestCrossFileTaint(t *testing.T) {
	cases := []struct {
		name     string
		files    map[string]string
		rule     string
		wantFile string // file the finding must be in; "" = no finding
	}{
		{
			name: "go same package, other file",
			files: map[string]string{
				"handler.go": "package app\nimport \"net/http\"\nfunc Up(w http.ResponseWriter, r *http.Request) {\n\tsave(r.FormValue(\"p\"))\n}\n",
				"store.go":   "package app\nimport \"os\"\nfunc save(p string) {\n\tos.Open(p)\n}\n",
			},
			rule: "go-path-traversal", wantFile: "store.go",
		},
		{
			name: "go module-local package",
			files: map[string]string{
				"go.mod":          "module example.com/app\n\ngo 1.22\n",
				"api/handler.go":  "package api\nimport (\n\t\"net/http\"\n\tst \"example.com/app/store\"\n)\nfunc Up(w http.ResponseWriter, r *http.Request) {\n\tst.Save(r.FormValue(\"p\"))\n}\n",
				"store/store.go":  "package store\nimport \"os\"\nfunc Save(p string) {\n\tos.Open(p)\n}\n",
				"store/unused.go": "package store\nimport \"os\"\nfunc Load(p string) {\n\tos.Open(p)\n}\n",
			},
			rule: "go-path-traversal", wantFile: "store/store.go",
		},
		{
			name: "go method on the caller's receiver",
			files: map[string]string{
				"h.go":     "package app\nimport \"net/http\"\ntype H struct{ dir string }\nfunc (h *H) Up(w http.ResponseWriter, r *http.Request) {\n\th.save(r.FormValue(\"p\"))\n}\n",
				"h_fs.go":  "package app\nimport \"os\"\nfunc (h *H) save(p string) {\n\tos.Open(p)\n}\n",
				"other.go": "package app\nimport \"os\"\ntype Other struct{}\nfunc (o Other) save(p string) {\n\tos.Open(p)\n}\n",
			},
			rule: "go-path-traversal", wantFile: "h_fs.go",
		},
		{
			name: "go closure handler",
			files: map[string]string{
				"main.go":  "package app\nimport \"net/http\"\nfunc routes() {\n\thttp.HandleFunc(\"/\", func(w http.ResponseWriter, r *http.Request) {\n\t\tsave(r.FormValue(\"p\"))\n\t})\n}\n",
				"store.go": "package app\nimport \"os\"\nfunc save(p string) {\n\tos.Open(p)\n}\n",
			},
			rule: "go-path-traversal", wantFile: "store.go",
		},
		{
			name: "go test file caller seeds nothing",
			files: map[string]string{
				"h_test.go": "package app\nimport \"net/http\"\nfunc helper(r *http.Request) {\n\tsave(r.FormValue(\"p\"))\n}\n",
				"store.go":  "package app\nimport \"os\"\nfunc save(p string) {\n\tos.Open(p)\n}\n",
			},
			rule: "go-path-traversal",
		},
		{
			name: "python from-import",
			files: map[string]string{
				"views.py": "from flask import request\nfrom files import read_file\ndef view():\n    return read_file(request.args['p'])\n",
				"files.py": "import os\ndef read_file(p):\n    return open(p).read()\n",
			},
			rule: "py-path-traversal", wantFile: "files.py",
		},
		{
			name: "python module attribute",
			files: map[string]string{
				"views.py":       "from flask import request\nimport file_utils\ndef view():\n    return file_utils.read_file(request.args['p'])\n",
				"file_utils.py":  "def read_file(p):\n    return open(p).read()\n",
				"other_utils.py": "def read_file(p):\n    return open(p).read()\n",
			},
			rule: "py-path-traversal", wantFile: "file_utils.py",
		},
		{
			name: "python self method skips self",
			files: map[string]string{
				"svc.py": "from flask import request\nclass Svc:\n    def view(self):\n        return self.read(request.args['p'])\n    def read(self, p):\n        return open(p).read()\n",
			},
			rule: "py-path-traversal", wantFile: "svc.py",
		},
		{
			name: "python bare call doesn't reach another file's method",
			files: map[string]string{
				"views.py": "from flask import request\ndef view():\n    return opener(request.args['p'])\n",
				"svc.py":   "class Svc:\n    def opener(self, p):\n        return open(self.base).read()\n",
			},
			rule: "py-path-traversal",
		},
		{
			name: "js express handler into another module",
			files: map[string]string{
				"routes.js": "const files = require('./files');\napp.get('/f', (req, res) => {\n  res.send(files.read(req.query.p));\n});\n",
				"files.js":  "const fs = require('fs');\nconst read = (p) => {\n  return fs.readFileSync(p);\n};\nmodule.exports = { read };\n",
			},
			rule: "js-path-traversal", wantFile: "files.js",
		},
		{
			name: "ts named import",
			files: map[string]string{
				"routes.ts":  "import { readUpload } from './storage';\napp.get('/f', (req, res) => {\n  readUpload(req.query.p);\n});\n",
				"storage.ts": "import fs from 'fs';\nexport function readUpload(p: string) {\n  return fs.readFileSync(p);\n}\n",
			},
			rule: "js-path-traversal", wantFile: "storage.ts",
		},
		{
			name: "java service field named after its class",
			files: map[string]string{
				"Controller.java":  "import javax.servlet.http.*;\nclass Controller {\n  UserService userService;\n  void get(HttpServletRequest request) throws Exception {\n    userService.find(request.getParameter(\"q\"));\n  }\n}\n",
				"UserService.java": "import java.sql.*;\nclass UserService {\n  Statement stmt;\n  void find(String q) throws Exception {\n    stmt.executeQuery(q);\n  }\n}\n",
			},
			rule: "java-sql-injection", wantFile: "UserService.java",
		},
		{
			name: "ruby module function",
			files: map[string]string{
				"controller.rb": "class FilesController\n  def show\n    Util.load(params[:p])\n  end\nend\n",
				"util.rb":       "module Util\n  def self.load(p)\n    File.read(p)\n  end\nend\n",
			},
			rule: "ruby-path-traversal", wantFile: "util.rb",
		},
		{
			name: "php static method",
			files: map[string]string{
				"index.php": "<?php\nUtil::run($_GET['c']);\n",
				"Util.php":  "<?php\nclass Util {\n  public static function run($c) {\n    system($c);\n  }\n}\n",
			},
			rule: "php-command-injection", wantFile: "Util.php",
		},
		{
			name: "untainted cross-file call",
			files: map[string]string{
				"views.py": "def view():\n    return read_file('/etc/app.conf')\n",
				"files.py": "def read_file(p):\n    return open(p).read()\n",
			},
			rule: "py-path-traversal",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range c.files {
				p := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			issues, err := Scan(dir)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, i := range issues {
				if i.RuleID == c.rule {
					rel, _ := filepath.Rel(dir, i.File)
					got = append(got, filepath.ToSlash(rel))
				}
			}
			switch {
			case c.wantFile == "" && len(got) > 0:
				t.Errorf("want no %s finding, got %v", c.rule, got)
			case c.wantFile != "" && (len(got) != 1 || got[0] != c.wantFile):
				t.Errorf("want one %s finding in %s, got %v", c.rule, c.wantFile, got)
			}
		})
	}
}
