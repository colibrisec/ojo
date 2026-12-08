// Package cli wires ojo's cobra commands.
package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

var Version = "dev"

// ErrFindingsFound signals "exit 1, print nothing" -- fs/image return it
// instead of calling os.Exit directly, so RunE stays testable in-process.
var ErrFindingsFound = errors.New("findings found")

func Root() *cobra.Command {
	root := &cobra.Command{
		Use:   "ojo",
		Short: "ojo is a security scanner for dependencies, secrets, misconfig, and code",
		// Errors are printed exactly once, by main.go -- without these,
		// cobra's own default error printing would double up with it.
		SilenceErrors: true,
		SilenceUsage:  true,
		Long: `ojo is a security scanner for dependencies, secrets, misconfig, and code.

Scanners (--scanners, comma-separated; ojo image takes vuln, license, secret and signature, ojo vm vuln, license and secret, ojo sbom vuln and license):
  vuln       known CVEs in dependency manifests (default)
  secret     hardcoded credentials, API keys, tokens
  misconfig  Dockerfile / Kubernetes / Terraform / CloudFormation / MCP / skill / APK misconfiguration
  sast       source-level issues (Go, Python, JS/TS, PHP, Ruby, Java)
  quality    maintainability smells: complexity, length, nesting, params, duplication
  license    dependency licenses against the policy in .ojo.yaml

Output formats (-f/--format, every command):
  table      human-readable box-drawn table (default)
  json       machine-readable
  sbom       CycloneDX SBOM of discovered packages and their licenses, skips vulnerability scanning
  spdx       SPDX 2.3 JSON SBOM, as sbom
  sarif      SARIF 2.1.0, for GitHub code scanning and similar tooling
  vex        OpenVEX document for the vulnerability findings`,
		Example: `  ojo fs .
  ojo fs --scanners vuln,secret,misconfig,sast,quality .
  ojo fs -f sarif . > results.sarif
  ojo fs -g .
  ojo image python:3.14-slim
  ojo vm ubuntu-24.04-server-cloudimg-amd64.img
  ojo sbom bom.cdx.json`,
		Version: Version,
	}
	root.AddCommand(fsCmd())
	root.AddCommand(imageCmd())
	root.AddCommand(vmCmd())
	root.AddCommand(sbomCmd())
	root.AddCommand(dbCmd())
	root.AddCommand(reviewCmd())
	return root
}
