package cli

import (
	"fmt"
	"os"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/spf13/cobra"

	"github.com/colibrisec/ojo/internal/alas"
	"github.com/colibrisec/ojo/internal/config"
	"github.com/colibrisec/ojo/internal/ignore"
	"github.com/colibrisec/ojo/internal/image"
	"github.com/colibrisec/ojo/internal/model"
	"github.com/colibrisec/ojo/internal/report"
	"github.com/colibrisec/ojo/internal/review"
	"github.com/colibrisec/ojo/internal/secret"
	"github.com/colibrisec/ojo/internal/vex"
)

func imageCmd() *cobra.Command {
	var t packageTarget
	var platform string
	var sigKey, certIdentity, certIdentityRe, certIssuer, certIssuerRe string

	cmd := &cobra.Command{
		Use:   "image [ref]",
		Short: "Scan a container image for vulnerable packages, secrets, and signatures",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ref := args[0]
			run, extra, err := t.prepare(cmd, "image", "signature")
			if err != nil {
				return err
			}
			opts := run.opts
			opts.Platform = platform
			if extra["signature"] {
				pol := &image.SignaturePolicy{
					Identity: certIdentity, IdentityRegexp: certIdentityRe,
					Issuer: certIssuer, IssuerRegexp: certIssuerRe,
					Note: func(s string) { fmt.Fprintln(cmd.ErrOrStderr(), s) },
				}
				if sigKey != "" {
					if pol.KeyPEM, err = os.ReadFile(sigKey); err != nil {
						return fmt.Errorf("reading --signature-key: %w", err)
					}
				}
				opts.Signatures = pol
			} else if sigKey != "" || certIdentity != "" || certIdentityRe != "" || certIssuer != "" || certIssuerRe != "" {
				return fmt.Errorf("--signature-key and --certificate-* need --scanners signature")
			}
			fmt.Fprintln(cmd.ErrOrStderr(), "Pulling and scanning image layers...")
			res, err := imageScan(cmd.Context(), ref, opts)
			if err != nil {
				return err
			}
			return t.report(cmd, run, ref, res)
		},
	}

	t.register(cmd, "comma-separated scanners to run: vuln, license, secret, signature")
	cmd.Flags().StringVar(&sigKey, "signature-key", "", "with --scanners signature: path to a PEM public key the image must be signed with (cosign sign --key); default is keyless Sigstore verification")
	cmd.Flags().StringVar(&certIdentity, "certificate-identity", "", "with --scanners signature: required signer identity (certificate SAN, e.g. an email or workflow URL), as cosign verify")
	cmd.Flags().StringVar(&certIdentityRe, "certificate-identity-regexp", "", "with --scanners signature: regular expression the signer identity must match")
	cmd.Flags().StringVar(&certIssuer, "certificate-oidc-issuer", "", "with --scanners signature: required OIDC issuer of the signer, e.g. https://token.actions.githubusercontent.com")
	cmd.Flags().StringVar(&certIssuerRe, "certificate-oidc-issuer-regexp", "", "with --scanners signature: regular expression the OIDC issuer must match")
	cmd.Flags().StringVar(&platform, "platform", "", "image platform to pull as os/arch, e.g. linux/arm64 (default: linux/amd64)")
	return cmd
}

// packageTarget holds the flags and reporting shared by the commands that
// scan an installed system's packages: ojo image and ojo vm.
type packageTarget struct {
	format, configPath, ignoreFile, cyclonedxVersion, vexFile string
	scanners, secretRulesFile, failOn                         string
	kev, sarifOmitSuppressed, noLicenseLookup                 bool
	off                                                       offlineOpts
	rev                                                       reviewOpts
	sev                                                       severityOpts
}

type targetRun struct {
	cfg                 *config.Config
	failOnLevel         string
	sbomVersion         cdx.SpecVersion
	runVuln, runLicense bool
	opts                image.Options
}

func (t *packageTarget) register(cmd *cobra.Command, scannersUsage string) {
	cmd.Flags().StringVarP(&t.format, "format", "f", "table", "output format: table, json, sbom, spdx, sarif, vex")
	cmd.Flags().StringVar(&t.scanners, "scanners", "vuln", scannersUsage)
	cmd.Flags().StringVar(&t.failOn, "fail-on", "any", failOnUsage)
	t.sev.register(cmd)
	cmd.Flags().StringVar(&t.secretRulesFile, "secret-rules-file", "", "path to a YAML file of additional secret rules (same shape as the built-in set), run alongside --scanners secret")
	cmd.Flags().StringVar(&t.configPath, "config", "", "path to a .ojo.yaml config file (default: .ojo.yaml in the current directory, if present)")
	cmd.Flags().StringVar(&t.ignoreFile, "ignore-file", "", "path to a .ojoignore file (default: .ojoignore in the current directory, if present)")
	cmd.Flags().StringVar(&t.cyclonedxVersion, "cyclonedx-version", "", "CycloneDX spec version for -f sbom output, e.g. 1.4 (default: latest)")
	cmd.Flags().BoolVar(&t.kev, "kev", false, "flag findings whose CVE is in CISA's Known Exploited Vulnerabilities catalog (confirmed real-world exploitation); annotation only, doesn't affect exit code")
	cmd.Flags().BoolVar(&t.sarifOmitSuppressed, "sarif-omit-suppressed", false, "omit results suppressed by .ojoignore or a VEX file from -f sarif output instead of marking them suppressed; for consumers such as GitHub code scanning that ignore SARIF suppressions")
	cmd.Flags().BoolVar(&t.noLicenseLookup, "no-license-lookup", false, noLicenseLookupUsage)
	t.off.register(cmd)
	t.rev.register(cmd)
	cmd.Flags().StringVar(&t.vexFile, "vex-file", "", "path to an OpenVEX document; suppresses findings its not_affected/fixed statements cover (matched by product purl and CVE/alias)")
}

// prepare loads the config and resolves the shared flags. extra names the
// scanners this command takes besides vuln, license and secret; the result
// says which of them were asked for.
func (t *packageTarget) prepare(cmd *cobra.Command, command string, extra ...string) (*targetRun, map[string]bool, error) {
	cfg, err := config.Load(t.configPath)
	if err != nil {
		return nil, nil, fmt.Errorf("loading config: %w", err)
	}
	t.off.resolve(cmd, cfg.Offline, cfg.DBDir)
	if t.off.offline {
		t.noLicenseLookup = true
	}
	run := &targetRun{cfg: cfg}
	run.failOnLevel, err = resolveFailOn(t.failOn, cmd.Flags().Changed("fail-on"), cfg.FailOn)
	if err != nil {
		return nil, nil, err
	}
	if err := t.sev.resolve(cmd, cfg.Severity); err != nil {
		return nil, nil, err
	}
	if cfg.Format != "" && !cmd.Flags().Changed("format") {
		t.format = cfg.Format
	}
	if run.sbomVersion, err = report.ParseCycloneDXVersion(t.cyclonedxVersion); err != nil {
		return nil, nil, err
	}
	asked := map[string]bool{}
	rest := t.scanners
	for _, name := range append([]string{"secret"}, extra...) {
		asked[name], rest = takeScanner(rest, name)
	}
	run.runVuln, run.runLicense, err = packageScanners(command, rest)
	if err != nil {
		return nil, nil, fmt.Errorf("%w (ojo %s also takes %s)", err, command, strings.Join(append([]string{"secret"}, extra...), " and "))
	}
	if asked["secret"] {
		var rules []secret.Rule
		if t.secretRulesFile != "" {
			if rules, err = secret.LoadRules(t.secretRulesFile); err != nil {
				return nil, nil, fmt.Errorf("loading secret rules: %w", err)
			}
		}
		if rules, err = secret.Rules(rules); err != nil {
			return nil, nil, err
		}
		run.opts.Secrets = func(path string, data []byte) []model.Issue { return secret.ScanContent(path, data, rules) }
		run.opts.IsCandidate = secret.IsConfigFile
	}
	return run, asked, nil
}

// report checks what a scan found and writes it in the requested format.
func (t *packageTarget) report(cmd *cobra.Command, run *targetRun, ref string, res image.Result) error {
	pkgs := res.Packages
	// Machine-readable formats fall through and emit an empty but
	// well-formed document -- a plain-text line on stdout would
	// break anything parsing it (e.g. a SARIF upload).
	if len(pkgs) == 0 && len(res.Issues) == 0 && !isMachineFormat(t.format) {
		fmt.Fprintln(cmd.OutOrStdout(), "No packages found.")
		return nil
	}
	switch t.format {
	case "sbom":
		return report.SBOM(cmd.OutOrStdout(), withLicenses(cmd, pkgs, t.noLicenseLookup), run.sbomVersion)
	case "spdx":
		return report.SPDX(cmd.OutOrStdout(), withLicenses(cmd, pkgs, t.noLicenseLookup), ref, Version, time.Now())
	}

	var findings []model.Finding
	if run.runVuln {
		if distro := image.WithoutAdvisories(pkgs); distro != "" {
			return fmt.Errorf("%s: ojo has no advisories for %q, so its OS packages can't be checked for vulnerabilities (-f sbom still lists them, and --scanners license still checks them)", ref, distro)
		}
		var err error
		if findings, err = imageVulns(cmd, &t.off, pkgs); err != nil {
			return err
		}
	}
	issues := res.Issues
	if run.runLicense {
		issues = append(issues, checkLicenses(cmd, pkgs, run.cfg.License, t.noLicenseLookup)...)
	}
	return writeFindings(cmd, fmt.Sprintf("%s (%s)", ref, res.OS), findings, issues, findingsOutput{
		format: t.format, ignoreFile: t.ignoreFile, vexFile: t.vexFile, kev: t.kev, sarifOmitSuppressed: t.sarifOmitSuppressed, failOn: run.failOnLevel, offline: t.off.offline,
		failOnSet: cmd.Flags().Changed("fail-on") || run.cfg.FailOn != "", cfg: run.cfg, rev: &t.rev, sev: &t.sev,
	})
}

// imageVulns checks an image's packages against the advisories that cover
// each: Amazon's own for Amazon Linux packages, OSV for everything else
// (including the Node.js packages of an Amazon Linux image).
func imageVulns(cmd *cobra.Command, off *offlineOpts, pkgs []model.Package) ([]model.Finding, error) {
	var amazon, rest []model.Package
	for _, p := range pkgs {
		if alas.Covers(p) {
			amazon = append(amazon, p)
		} else {
			rest = append(rest, p)
		}
	}

	var findings []model.Finding
	if len(amazon) > 0 && off.offline {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: %d Amazon Linux package(s) weren't checked: Amazon's advisories aren't in the offline database\n", len(amazon))
	} else if len(amazon) > 0 {
		fmt.Fprintln(cmd.ErrOrStderr(), "Checking Amazon Linux security advisories...")
		found, err := alasScan(cmd.Context(), amazon)
		if err != nil {
			return nil, fmt.Errorf("checking Amazon Linux advisories: %w", err)
		}
		findings = found
	}
	if len(rest) > 0 {
		if off.offline {
			fmt.Fprintln(cmd.ErrOrStderr(), "Checking the local vulnerability database...")
		} else {
			fmt.Fprintln(cmd.ErrOrStderr(), "Querying OSV for known vulnerabilities...")
		}
		found, err := off.vulnScan(cmd, rest)
		if err != nil {
			return nil, fmt.Errorf("querying OSV: %w", err)
		}
		findings = append(findings, found...)
	}
	return findings, nil
}

func isMachineFormat(format string) bool {
	switch format {
	case "json", "sarif", "sbom", "spdx", "vex":
		return true
	}
	return false
}

type findingsOutput struct {
	format, ignoreFile, vexFile, failOn string
	kev, sarifOmitSuppressed, offline   bool
	failOnSet                           bool
	cfg                                 *config.Config
	rev                                 *reviewOpts
	sev                                 *severityOpts
}

// writeFindings applies KEV, .ojoignore and VEX to findings (and
// .ojoignore to issues) and writes them
// in the requested format.
func writeFindings(cmd *cobra.Command, target string, findings []model.Finding, issues []model.Issue, o findingsOutput) error {
	if o.kev {
		if err := annotateKEV(cmd, findings, o.offline); err != nil {
			return err
		}
	}

	ignoreRules, err := ignore.Load(o.ignoreFile)
	if err != nil {
		return fmt.Errorf("loading ignore file: %w", err)
	}
	vexStatements, err := vex.Load(o.vexFile)
	if err != nil {
		return fmt.Errorf("loading VEX file: %w", err)
	}
	review.Fingerprint("", findings, issues)
	findings, issues = o.sev.filter(findings, issues)
	kept, suppressed, keptIssues, suppressedIssues := ignore.Apply(findings, issues, ignoreRules, "", time.Now())
	findings, issues = kept, keptIssues
	if len(vexStatements) > 0 {
		vexKept, vexSuppressed := vex.Apply(findings, vexStatements)
		findings = vexKept
		suppressed = append(suppressed, vexSuppressed...)
	}

	rep := report.Report{Target: target, Findings: findings, Issues: issues, SuppressedFindings: suppressed, SuppressedIssues: suppressedIssues}
	fail, err := o.rev.apply(cmd, &rep, o.cfg, o.failOn, o.failOnSet)
	if err != nil {
		return err
	}
	findings, issues = rep.Findings, rep.Issues
	switch o.format {
	case "json":
		if err := rep.JSON(cmd.OutOrStdout()); err != nil {
			return err
		}
	case "sarif":
		if err := rep.SARIFWith(cmd.OutOrStdout(), "", report.SARIFOptions{OmitSuppressed: o.sarifOmitSuppressed}); err != nil {
			return err
		}
	case "vex":
		doc := vex.Generate(findings, "ojo "+Version, time.Now())
		if err := vex.Write(cmd.OutOrStdout(), doc); err != nil {
			return err
		}
	default:
		rep.Table(cmd.OutOrStdout(), "")
	}

	if fail {
		return ErrFindingsFound
	}
	return nil
}
