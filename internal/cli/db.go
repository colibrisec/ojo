package cli

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/colibrisec/ojo/internal/model"
	"github.com/colibrisec/ojo/internal/osv"
)

const staleAfter = 7 * 24 * time.Hour

func dbCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "db",
		Short: "Manage the local vulnerability database used by --offline",
	}
	var dir, mirror, ecosystems string
	update := &cobra.Command{
		Use:   "update",
		Short: "Download OSV advisories for offline scanning",
		Long: `Download OSV's advisories into a local database that --offline scans
match against, so scans need no network access and send no package names
out. Language ecosystems are downloaded by default (about 310 MB, most of
it npm); add OS distributions with --ecosystems to scan images offline.

On an air-gapped runner, copy the database directory over, or mirror OSV's
<ecosystem>/all.zip files and point --mirror at the mirror's URL or directory.`,
		Example: `  ojo db update
  ojo db update --ecosystems npm,PyPI,Debian
  ojo db update --mirror https://osv-mirror.internal.example
  ojo db update --mirror /mnt/osv-dumps --db-dir /opt/ojo-db`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ecos, err := parseEcosystems(ecosystems)
			if err != nil {
				return err
			}
			return osv.Update(cmd.Context(), dbDirOr(dir), mirror, ecos, cmd.ErrOrStderr())
		},
	}
	update.Flags().StringVar(&dir, "db-dir", "", "database directory (default: $OJO_DB_DIR, or ojo's cache directory, e.g. ~/.cache/ojo/osv)")
	update.Flags().StringVar(&mirror, "mirror", osv.DefaultMirror, "where to download <ecosystem>/all.zip from: a URL or a local directory")
	update.Flags().StringVar(&ecosystems, "ecosystems", "", "comma-separated ecosystems to download, \"language\" or \"os\" for each group, \"all\" for both (default: language)")

	var statusDir string
	status := &cobra.Command{
		Use:   "status",
		Short: "Show what the local vulnerability database holds and how old it is",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			statusDir = dbDirOr(statusDir)
			st := osv.Status(statusDir)
			if len(st) == 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "No database in %s. Run `ojo db update`.\n", statusDir)
				return nil
			}
			names := make([]string, 0, len(st))
			for n := range st {
				names = append(names, n)
			}
			sort.Strings(names)
			fmt.Fprintln(cmd.OutOrStdout(), statusDir)
			for _, n := range names {
				note := ""
				if time.Since(st[n]) > staleAfter {
					note = "  (stale)"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "  %-12s updated %s%s\n", n, st[n].Local().Format("2006-01-02 15:04"), note)
			}
			return nil
		},
	}
	status.Flags().StringVar(&statusDir, "db-dir", "", "database directory (default: $OJO_DB_DIR, or ojo's cache directory, e.g. ~/.cache/ojo/osv)")
	cmd.AddCommand(update, status)
	return cmd
}

func dbDirOr(dir string) string {
	if dir != "" {
		return dir
	}
	return osv.DefaultDBDir()
}

func parseEcosystems(s string) ([]string, error) {
	if strings.TrimSpace(s) == "" {
		return osv.LanguageEcosystems, nil
	}
	known := map[string]string{}
	for _, e := range append(append([]string{}, osv.LanguageEcosystems...), osv.OSEcosystems...) {
		known[strings.ToLower(e)] = e
	}
	var out []string
	add := func(e string) {
		for _, x := range out {
			if x == e {
				return
			}
		}
		out = append(out, e)
	}
	for _, part := range strings.Split(s, ",") {
		switch p := strings.ToLower(strings.TrimSpace(part)); p {
		case "":
		case "language":
			for _, e := range osv.LanguageEcosystems {
				add(e)
			}
		case "os":
			for _, e := range osv.OSEcosystems {
				add(e)
			}
		case "all":
			for _, e := range append(append([]string{}, osv.LanguageEcosystems...), osv.OSEcosystems...) {
				add(e)
			}
		default:
			e, ok := known[p]
			if !ok {
				return nil, fmt.Errorf("unknown ecosystem %q (known: %s, %s)", part, strings.Join(osv.LanguageEcosystems, ", "), strings.Join(osv.OSEcosystems, ", "))
			}
			add(e)
		}
	}
	return out, nil
}

// offlineOpts are the --offline and --db-dir flags shared by the scanning
// commands.
type offlineOpts struct {
	offline bool
	dbDir   string
	db      *osv.DB
}

func (o *offlineOpts) register(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&o.offline, "offline", false, "match against the local database written by 'ojo db update' and make no network requests (license, CocoaPods and KEV lookups use local data only)")
	cmd.Flags().StringVar(&o.dbDir, "db-dir", "", "local vulnerability database directory for --offline (default: $OJO_DB_DIR, or ojo's cache directory)")
}

// resolve applies .ojo.yaml's offline settings where the flags weren't given.
func (o *offlineOpts) resolve(cmd *cobra.Command, offline bool, dbDir string) {
	if offline && !cmd.Flags().Changed("offline") {
		o.offline = true
	}
	if dbDir != "" && !cmd.Flags().Changed("db-dir") {
		o.dbDir = dbDir
	}
}

// pods resolves CocoaPods repositories, which needs the network.
func (o *offlineOpts) pods(cmd *cobra.Command, pkgs []model.Package) []model.Package {
	if !o.offline {
		return resolvePods(cmd, pkgs)
	}
	if hasPods(pkgs) {
		fmt.Fprintln(cmd.ErrOrStderr(), "warning: CocoaPods pods can't be resolved to their repositories offline and weren't checked for vulnerabilities")
	}
	return pkgs
}

// vulnScan checks pkgs against OSV, or the local database when offline.
func (o *offlineOpts) vulnScan(cmd *cobra.Command, pkgs []model.Package) (findings []model.Finding, err error) {
	if !o.offline {
		return osvScan(cmd.Context(), pkgs)
	}
	if o.db == nil {
		if o.db, err = osv.OpenDB(dbDirOr(o.dbDir)); err != nil {
			return nil, err
		}
	}
	findings, err = o.db.Scan(cmd.Context(), pkgs)
	if err != nil {
		return nil, err
	}
	if stale := o.db.Stale(staleAfter); len(stale) > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: the local vulnerability database for %s is more than a week old; run `ojo db update`\n", strings.Join(stale, ", "))
	}
	return findings, nil
}
