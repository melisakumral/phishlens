package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/melisakumral/phishlens/internal/history"
	"github.com/melisakumral/phishlens/internal/logging"
	"github.com/melisakumral/phishlens/internal/server"
)

func init() {
	register(command{
		name:    "serve",
		usage:   "serve [flags] [./inbox]",
		summary: "open the dashboard on 127.0.0.1, watching a folder",
		run:     runServe,
	})
}

// serveCtx lets tests stop the server; it is a signal context otherwise.
var serveCtx = func() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// serveListening is called with the listener address once serving starts.
var serveListening = func(string) {}

func runServe(args []string, stdout, stderr io.Writer) error {
	var c common
	fs := newFlagSet("serve", stderr)
	c.bind(fs, false)
	addr := fs.String("addr", "127.0.0.1:7979", "listen address")
	token := fs.String("token", os.Getenv("PHISHLENS_TOKEN"), "access token (default: $PHISHLENS_TOKEN, else random and printed at start)")
	allowRemote := fs.Bool("allow-remote", false, "allow listening on a non-loopback address")
	hist := fs.String("history", "", "keep verdict history in this JSON Lines file (default: memory only)")
	poll := fs.Duration("poll", 2*time.Second, "how often to look for new or changed .eml files")
	level := fs.String("log-level", "info", "log level: debug, info, warn, error")
	asJSON := fs.Bool("log-json", false, "write logs as JSON")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return errors.New("give at most one inbox folder or .eml file")
	}
	inbox := ""
	if len(pos) == 1 {
		inbox = pos[0]
	}
	log, err := logging.New(stderr, *level, *asJSON)
	if err != nil {
		return err
	}
	set, err := c.ruleSet()
	if err != nil {
		return err
	}
	store, err := history.Open(*hist, 0)
	if err != nil {
		return err
	}
	srv, err := server.New(server.Config{
		Addr: *addr, Token: *token, AllowRemote: *allowRemote, Inbox: inbox,
		Rules: set, History: store, Poll: *poll, Logger: log,
	})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("http://%s/?token=%s#/overview", ln.Addr(), srv.Token())
	_, _ = fmt.Fprintf(stdout, "phishlens dashboard: %s\n", url)
	log.Info("serving", "addr", ln.Addr().String(), "inbox", inbox)
	serveListening(ln.Addr().String())
	ctx, stop := serveCtx()
	defer stop()
	return srv.Serve(ctx, ln)
}
