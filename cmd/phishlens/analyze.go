package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/melisakumral/phishlens/internal/engine"
	"github.com/melisakumral/phishlens/internal/report"
)

func init() {
	register(command{
		name:    "analyze",
		usage:   "analyze [flags] mail.eml",
		summary: "score one message and explain why (- reads stdin)",
		run:     runAnalyze,
	})
}

// stdin is replaced in tests.
var stdin io.Reader = os.Stdin

func runAnalyze(args []string, stdout, stderr io.Writer) error {
	var c common
	fs := newFlagSet("analyze", stderr)
	c.bind(fs, true)
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("give exactly one .eml file (or - for standard input)")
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
	var raw []byte
	name := filepath.Base(pos[0])
	if pos[0] == "-" {
		raw, err = io.ReadAll(io.LimitReader(stdin, 26<<20))
		name = "stdin"
	} else {
		raw, err = os.ReadFile(pos[0]) // #nosec G304 G703 -- the user names the file to inspect
	}
	if err != nil {
		return err
	}
	r, err := engine.AnalyzeBytes(raw, name, set)
	if err != nil {
		return err
	}
	if err := report.WriteReport(stdout, format, r); err != nil {
		return err
	}
	if err := c.recordHistory([]*engine.Report{r}); err != nil {
		return err
	}
	if fail >= 0 && r.Score >= fail {
		return exitError{code: exitFail}
	}
	return nil
}
