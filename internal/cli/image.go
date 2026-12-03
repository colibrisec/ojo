package cli

import (
	"fmt"
	"os"
	"time"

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
	var format string
	var configPath string
	var ignoreFile string
	var platform string
	var cyclonedxVersion string
	var kevFlag bool
	var vexFile string
	var sarifOmitSuppressed bool
	var noLicenseLookup bool
	var scanners string
	var secretRulesFile string
	var sigKey, certIdentity, certIdentityRe, certIssuer, certIssuerRe string
	var failOn string
	var off offlineOpts
	var rev reviewOpts
	var sev severityOpts

	cmd := &cobra.Command{
		Use:   "image [ref]",
		Short: "Scan a container image for vulnerable packages, secrets, and signatures",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ref := args[0]

			cfg, err := config.Load(configPath)
			if err != nil {
				return fmt.Errorf("loading config: %w", err)
			}
			off.resolve(cmd, cfg.Offline, cfg.DBDir)
			if off.offline {
				noLicenseLookup = true
			}
			failOnLevel, err := resolveFailOn(failOn, cmd.Flags().Changed("fail-on"), cfg.FailOn)
			if err != nil {
				return err
			}
			if err := sev.resolve(cmd, cfg.Severity); err != nil {
				return err
			}
			if cfg.Format != "" && !cmd.Flags().Changed("format") {
				format = cfg.Format
			}
			sbomVersion, err := report.ParseCycloneDXVersion(cyclonedxVersion)
			if err != nil {
				return err
			}
			runSignature, rest := takeScanner(scanners, "signature")
			runSecret, rest := takeScanner(rest, "secret")
			runVuln, runLicense, err := packageScanners("image", rest)
			if err != nil {
				return fmt.Errorf("%w (ojo image also takes secret and signature)", err)
			}
			opts := image.Options{Platform: platform}
			if runSignature {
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
			if runSecret {
				var extra []secret.Rule
				if secretRulesFile != "" {
					if extra, err = secret.LoadRules(secretRulesFile); err != nil {
						return fmt.Errorf("loading secret rules: %w", err)
					}
				}
				rules, err := secret.Rules(extra)
				if err != nil {
					return err
				}
				opts.Secrets = func(path string, data []byte) []model.Issue { return secret.ScanContent(path, data, rules) }
				opts.IsCandidate = secret.IsConfigFile
			}
			fmt.Fprintln(cmd.ErrOrStderr(), "Pulling and scanning image layers...")
			res, err := imageScan(cmd.Context(), ref, opts)
			if err != nil {
				return err
			}
			pkgs, osLabel := res.Packages, res.OS
			// Machine-readable formats fall through and emit an empty but
			// well-formed document -- a plain-text line on stdout would
			// break anything parsing it (e.g. a SARIF upload).
			if len(pkgs) == 0 && len(res.Issues) == 0 && !isMachineFormat(format) {
				fmt.Fprintln(cmd.OutOrStdout(), "No packages found.")
				return nil
			}

			if format == "sbom" {
				return report.SBOM(cmd.OutOrStdout(), withLicenses(cmd, pkgs, noLicenseLookup), sbomVersion)
			}
			if format == "spdx" {
				return report.SPDX(cmd.OutOrStdout(), withLicenses(cmd, pkgs, noLicenseLookup), ref, Version, time.Now())
			}

			var findings []model.Finding
			if runVuln {
				if distro := image.WithoutAdvisories(pkgs); distro != "" {
					return fmt.Errorf("%s: ojo has no advisories for %q, so its OS packages can't be checked for vulnerabilities (-f sbom still lists them, and --scanners license still checks them)", ref, distro)
				}
				findings, err = imageVulns(cmd, &off, pkgs)
				if err != nil {
					return err
				}
			}
			issues := res.Issues
			if runLicense {
				issues = append(issues, checkLicenses(cmd, pkgs, cfg.License, noLicenseLookup)...)
			}
			return writeFindings(cmd, fmt.Sprintf("%s (%s)", ref, osLabel), findings, issues, findingsOutput{
				format: format, ignoreFile: ignoreFile, vexFile: vexFile, kev: kevFlag, sarifOmitSuppressed: sarifOmitSuppressed, failOn: failOnLevel, offline: off.offline,
				failOnSet: cmd.Flags().Changed("fail-on") || cfg.FailOn != "", cfg: cfg, rev: &rev, sev: &sev,
			})
		},
	}

	cmd.Flags().StringVarP(&format, "format", "f", "table", "output format: table, json, sbom, spdx, sarif, vex")
	cmd.Flags().StringVar(&scanners, "scanners", "vuln", "comma-separated scanners to run: vuln, license, secret, signature")
	cmd.Flags().StringVar(&sigKey, "signature-key", "", "with --scanners signature: path to a PEM public key the image must be signed with (cosign sign --key); default is keyless Sigstore verification")
	cmd.Flags().StringVar(&certIdentity, "certificate-identity", "", "with --scanners signature: required signer identity (certificate SAN, e.g. an email or workflow URL), as cosign verify")
	cmd.Flags().StringVar(&certIdentityRe, "certificate-identity-regexp", "", "with --scanners signature: regular expression the signer identity must match")
	cmd.Flags().StringVar(&certIssuer, "certificate-oidc-issuer", "", "with --scanners signature: required OIDC issuer of the signer, e.g. https://token.actions.githubusercontent.com")
	cmd.Flags().StringVar(&certIssuerRe, "certificate-oidc-issuer-regexp", "", "with --scanners signature: regular expression the OIDC issuer must match")
	cmd.Flags().StringVar(&failOn, "fail-on", "any", failOnUsage)
	sev.register(cmd)
	cmd.Flags().StringVar(&secretRulesFile, "secret-rules-file", "", "path to a YAML file of additional secret rules (same shape as the built-in set), run alongside --scanners secret")
	cmd.Flags().StringVar(&configPath, "config", "", "path to a .ojo.yaml config file (default: .ojo.yaml in the current directory, if present)")
	cmd.Flags().StringVar(&ignoreFile, "ignore-file", "", "path to a .ojoignore file (default: .ojoignore in the current directory, if present)")
	cmd.Flags().StringVar(&platform, "platform", "", "image platform to pull as os/arch, e.g. linux/arm64 (default: linux/amd64)")
	cmd.Flags().StringVar(&cyclonedxVersion, "cyclonedx-version", "", "CycloneDX spec version for -f sbom output, e.g. 1.4 (default: latest)")
	cmd.Flags().BoolVar(&kevFlag, "kev", false, "flag findings whose CVE is in CISA's Known Exploited Vulnerabilities catalog (confirmed real-world exploitation); annotation only, doesn't affect exit code")
	cmd.Flags().BoolVar(&sarifOmitSuppressed, "sarif-omit-suppressed", false, "omit results suppressed by .ojoignore or a VEX file from -f sarif output instead of marking them suppressed; for consumers such as GitHub code scanning that ignore SARIF suppressions")
	cmd.Flags().BoolVar(&noLicenseLookup, "no-license-lookup", false, noLicenseLookupUsage)
	off.register(cmd)
	rev.register(cmd)
	cmd.Flags().StringVar(&vexFile, "vex-file", "", "path to an OpenVEX document; suppresses findings its not_affected/fixed statements cover (matched by product purl and CVE/alias)")
	return cmd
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
