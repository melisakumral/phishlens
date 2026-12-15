package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/melisakumral/phishlens/internal/engine"
	"github.com/melisakumral/phishlens/internal/history"
	"github.com/melisakumral/phishlens/internal/report"
	"github.com/melisakumral/phishlens/internal/rules"
)

// exitFail is the status when a verdict reaches the -fail-on level.
const exitFail = 3

// listFlag collects a repeatable flag; comma-separated values also work.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

// common holds the flags shared by the analysis commands.
type common struct {
	rules   listFlag
	format  string
	failOn  string
	history string
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func (c *common) bind(fs *flag.FlagSet, analysis bool) {
	fs.Var(&c.rules, "rules", "extra rule file (JSON); repeat or separate with commas")
	if analysis {
		fs.StringVar(&c.format, "format", "table", "output format: table, json or markdown")
		fs.StringVar(&c.failOn, "fail-on", "", "exit with status 3 when a message reaches this level: low, suspicious, dangerous, critical")
		fs.StringVar(&c.history, "history", "", "append verdicts to this JSON Lines file")
	}
}

func (c *common) ruleSet() (*rules.Set, error) { return rules.Load(c.rules...) }

func (c *common) outFormat() (report.Format, error) { return report.ParseFormat(c.format) }

// failLevel returns the minimum score that fails the run, or -1.
func (c *common) failLevel() (int, error) {
	if c.failOn == "" {
		return -1, nil
	}
	for _, l := range engine.Levels {
		if strings.EqualFold(l.Name, c.failOn) && l.Name != "clean" {
			return l.Min, nil
		}
	}
	return 0, fmt.Errorf("unknown -fail-on level %q (want low, suspicious, dangerous or critical)", c.failOn)
}

func (c *common) recordHistory(reports []*engine.Report) error {
	if c.history == "" {
		return nil
	}
	st, err := history.Open(c.history, 0)
	if err != nil {
		return err
	}
	for _, r := range reports {
		if err := st.Add(history.FromReport(r, "cli")); err != nil {
			return err
		}
	}
	return nil
}

// parseArgs parses flags that may appear before, between or after the
// positional arguments, which flag.Parse alone does not allow. A lone "--"
// ends flag parsing.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		if rest[0] == "--" {
			return append(pos, rest[1:]...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}
