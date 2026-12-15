package main

import (
	"errors"
	"io"

	"github.com/melisakumral/phishlens/internal/report"
	"github.com/melisakumral/phishlens/internal/rules"
)

func init() {
	register(command{
		name:    "rules",
		usage:   "rules [flags]",
		summary: "list the weighted rules, or -export the default rule file",
		run:     runRules,
	})
}

func runRules(args []string, stdout, stderr io.Writer) error {
	var c common
	fs := newFlagSet("rules", stderr)
	c.bind(fs, false)
	fs.StringVar(&c.format, "format", "table", "output format: table, json or markdown")
	export := fs.Bool("export", false, "print the built-in rule file as JSON, a starting point for your own")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return errors.New("rules takes no arguments; pass rule files with -rules")
	}
	if *export {
		_, err := stdout.Write(rules.DefaultJSON())
		return err
	}
	format, err := c.outFormat()
	if err != nil {
		return err
	}
	set, err := c.ruleSet()
	if err != nil {
		return err
	}
	return report.WriteRules(stdout, format, set)
}
