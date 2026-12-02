package cli

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/colibrisec/ojo/internal/config"
	"github.com/colibrisec/ojo/internal/report"
	"github.com/colibrisec/ojo/internal/review"
)

// reviewOpts are the review and quality gate flags shared by the scanning
// commands.
type reviewOpts struct {
	reviewsFile   string
	writeBaseline bool
}

func (o *reviewOpts) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.reviewsFile, "reviews-file", "", "path to the reviews file (default: .ojo/reviews.yaml, or reviews: in .ojo.yaml); see ojo review")
	cmd.Flags().BoolVar(&o.writeBaseline, "write-baseline", false, "record every current finding in the quality gate's baseline (gate.baseline in .ojo.yaml, default .ojo/baseline.json), so the gate counts only new ones")
}

// apply sets fingerprints is the caller's job (before suppression); this
// applies reviews to rep, writes the baseline if asked, and evaluates the
// gate. It returns whether the run should fail, given failOn.
func (o *reviewOpts) apply(cmd *cobra.Command, rep *report.Report, cfg *config.Config, failOn string, failOnSet bool) (bool, error) {
	path := o.reviewsFile
	if path == "" {
		// A reviews file named in .ojo.yaml may not exist until the first
		// ojo review set; an explicit --reviews-file must.
		if _, err := os.Stat(cfg.Reviews); cfg.Reviews != "" && err == nil {
			path = cfg.Reviews
		}
	}
	reviews, err := review.Load(path)
	if err != nil {
		return false, fmt.Errorf("loading reviews: %w", err)
	}
	now := time.Now()
	kf, sf, ki, si, expired := review.Apply(reviews, rep.Findings, rep.Issues, now)
	rep.Findings, rep.Issues = kf, ki
	rep.SuppressedFindings = append(rep.SuppressedFindings, sf...)
	rep.SuppressedIssues = append(rep.SuppressedIssues, si...)
	for _, e := range expired {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: the review of %s (%s) expired on %s and no longer applies\n", e.Fingerprint, e.Rule, e.Expires)
	}

	gate := cfg.Gate
	baselinePath := ".ojo/baseline.json"
	if gate != nil && gate.Baseline != "" {
		baselinePath = gate.Baseline
	}
	if o.writeBaseline {
		n, err := review.WriteBaseline(baselinePath, rep.Findings, rep.Issues, now)
		if err != nil {
			return false, fmt.Errorf("writing baseline: %w", err)
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "Wrote %d findings to the baseline %s\n", n, baselinePath)
		return false, nil
	}
	if !gate.Configured() {
		return failsThreshold(failOn, rep.Findings, rep.Issues), nil
	}
	var baseline map[string]bool
	if gate.Baseline != "" {
		if baseline, err = review.LoadBaseline(gate.Baseline); err != nil {
			return false, err
		}
	}
	res := gate.Evaluate(rep.Findings, rep.Issues, baseline)
	rep.Gate = &res
	fmt.Fprintln(cmd.ErrOrStderr(), res.Summary())
	return !res.Passed || failOnSet && failsThreshold(failOn, rep.Findings, rep.Issues), nil
}

func reviewCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "review",
		Short: "Record decisions about findings in .ojo/reviews.yaml",
		Long: `Record a person's decision about a finding, by the fingerprint ojo shows
in JSON (fingerprint) and SARIF (partialFingerprints) output. Commit the
reviews file so everyone shares the decisions.

Statuses:
  safe            reviewed and not a problem here (e.g. a hotspot that's fine)
  false-positive  the rule is wrong about this code
  accepted        a real issue the team accepts for now (consider --expires)
  acknowledged    a real issue that stays reported, marked as reviewed

The first three suppress the finding; acknowledged keeps it, which also
satisfies the quality gate's unreviewed-hotspots limit.`,
	}
	var file, status, comment, reviewer, expires, rule, path string
	set := &cobra.Command{
		Use:   "set <fingerprint>",
		Short: "Add or update the review of a finding",
		Example: `  ojo review set 3f9a1c2e7b5d0a44 --status safe --comment "token only seeds a UI animation"
  ojo review set 8c2e01d94fa3b6e7 --status accepted --comment "fixed in the 2.0 rewrite" --expires 2027-03-01`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(comment) == "" {
				return fmt.Errorf("--comment is required: say why")
			}
			if expires != "" {
				if _, err := time.Parse("2006-01-02", expires); err != nil {
					return fmt.Errorf("--expires must be YYYY-MM-DD")
				}
			}
			var f review.File
			if _, err := os.Stat(file); file == "" || err == nil {
				if f, err = review.Load(file); err != nil {
					return err
				}
			}
			if reviewer == "" {
				reviewer = defaultReviewer()
			}
			e := review.Entry{Fingerprint: args[0], Rule: rule, File: path, Status: status, Reviewer: reviewer,
				Date: time.Now().Format("2006-01-02"), Comment: comment, Expires: expires}
			if err := f.Set(e); err != nil {
				return err
			}
			if err := review.Save(file, f); err != nil {
				return err
			}
			dest := file
			if dest == "" {
				dest = review.DefaultPath
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Recorded %s as %s in %s\n", args[0], status, dest)
			return nil
		},
	}
	set.Flags().StringVar(&file, "file", "", "reviews file (default .ojo/reviews.yaml)")
	set.Flags().StringVar(&status, "status", "", "safe, false-positive, accepted or acknowledged")
	set.Flags().StringVar(&comment, "comment", "", "why (required)")
	set.Flags().StringVar(&reviewer, "reviewer", "", "who decided (default: git config user.name, or $USER)")
	set.Flags().StringVar(&expires, "expires", "", "YYYY-MM-DD after which the review stops applying")
	set.Flags().StringVar(&rule, "rule", "", "the finding's rule or vulnerability ID, for readers of the file")
	set.Flags().StringVar(&path, "path", "", "the finding's file, for readers of the file")
	set.MarkFlagRequired("status")

	var listFile string
	list := &cobra.Command{
		Use:   "list",
		Short: "List recorded reviews",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			f, err := review.Load(listFile)
			if err != nil {
				return err
			}
			if len(f.Reviews) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "No reviews.")
				return nil
			}
			now := time.Now()
			for _, e := range f.Reviews {
				note := ""
				if e.Expired(now) {
					note = "  (expired " + e.Expires + ")"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s  %-14s %s %s  %s%s\n", e.Fingerprint, e.Status, e.Rule, e.File, e.Comment, note)
			}
			return nil
		},
	}
	list.Flags().StringVar(&listFile, "file", "", "reviews file (default .ojo/reviews.yaml)")
	cmd.AddCommand(set, list)
	return cmd
}

func defaultReviewer() string {
	if out, err := exec.Command("git", "config", "user.name").Output(); err == nil {
		if name := strings.TrimSpace(string(out)); name != "" {
			return name
		}
	}
	return os.Getenv("USER")
}
