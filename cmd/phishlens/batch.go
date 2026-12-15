package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/melisakumral/phishlens/internal/engine"
	"github.com/melisakumral/phishlens/internal/report"
)

func init() {
	register(command{
		name:    "batch",
		usage:   "batch [flags] ./inbox",
		summary: "score every .eml under a folder, riskiest first",
		run:     runBatch,
	})
}

func runBatch(args []string, stdout, stderr io.Writer) error {
	var c common
	flags := newFlagSet("batch", stderr)
	c.bind(flags, true)
	minScore := flags.Int("min-score", 0, "only list messages scoring at least this much")
	pos, err := parseArgs(flags, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errors.New("give at least one folder or .eml file")
	}
	format, err := c.outFormat()
	if err != nil {
		return err
	}
	fail, err := c.failLevel()
	if err != nil {
		return err
	}
	set, err := c.ruleSet()
	if err != nil {
		return err
	}
	files, err := collect(pos)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no .eml files found in %s", strings.Join(pos, ", "))
	}
	var all []*engine.Report
	var errs []string
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 G703 -- the user names the folder to inspect
		if err == nil {
			var r *engine.Report
			if r, err = engine.AnalyzeBytes(raw, filepath.Base(f), set); err == nil {
				all = append(all, r)
				continue
			}
		}
		errs = append(errs, fmt.Sprintf("%s: %v", f, err))
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].Score > all[j].Score })
	shown := all[:0:0]
	for _, r := range all {
		if r.Score >= *minScore {
			shown = append(shown, r)
		}
	}
	if err := report.WriteBatch(stdout, format, report.Batch{Stats: engine.Aggregate(all), Messages: shown, Errors: errs}); err != nil {
		return err
	}
	if err := c.recordHistory(all); err != nil {
		return err
	}
	if fail >= 0 && len(all) > 0 && all[0].Score >= fail {
		return exitError{code: exitFail}
	}
	return nil
}

// collect expands folders into the .eml files below them, sorted.
func collect(paths []string) ([]string, error) {
	var out []string
	for _, p := range paths {
		fi, err := os.Stat(p) // #nosec G703 -- a path the user passed
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() {
			out = append(out, p)
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error { // #nosec G703 -- a folder the user passed
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.EqualFold(filepath.Ext(path), ".eml") {
				out = append(out, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}
