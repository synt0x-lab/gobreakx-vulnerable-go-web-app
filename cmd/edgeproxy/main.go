// Command edgeproxy forwards TCP connections from published ports to
// services on an internal network. It is the only container of the
// development environment with a published port, so the services behind it
// need no route to the outside.
//
//	edgeproxy -map :8080=app:8080 -map :8025=mailpit:8025
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

type mapping struct{ listen, target string }

type mappings []mapping

func (m *mappings) String() string { return fmt.Sprint(*m) }

func (m *mappings) Set(v string) error {
	listen, target, ok := strings.Cut(v, "=")
	if !ok || listen == "" || target == "" {
		return errors.New("want listen=target")
	}
	*m = append(*m, mapping{listen, target})
	return nil
}

func main() {
	var ms mappings
	flag.Var(&ms, "map", "listen=target, repeatable")
	flag.Parse()
	if len(ms) == 0 {
		fmt.Fprintln(os.Stderr, "edgeproxy: no -map given")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var wg sync.WaitGroup
	for _, m := range ms {
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", m.listen)
		if err != nil {
			slog.Error("listen", "addr", m.listen, "err", err)
			os.Exit(1)
		}
		slog.Info("forwarding", "listen", m.listen, "target", m.target)
		wg.Go(func() { serve(ctx, ln, m.target) })
		go func() { <-ctx.Done(); _ = ln.Close() }()
	}
	wg.Wait()
}

func serve(ctx context.Context, ln net.Listener, target string) {
	d := net.Dialer{Timeout: 5 * time.Second}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = c.Close() }()
			up, err := d.DialContext(ctx, "tcp", target)
			if err != nil {
				slog.Warn("dial", "target", target, "err", err)
				return
			}
			defer func() { _ = up.Close() }()
			done := make(chan struct{}, 2)
			go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
			go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
			<-done
		}()
	}
}
