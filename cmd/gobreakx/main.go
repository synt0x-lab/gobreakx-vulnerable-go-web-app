// Command gobreakx runs the Breakpoint Events server.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/app"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/db"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/mail"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/seed"
)

const warning = `
  gobreakx is a training application. Do not expose it to a network or the
  internet. It listens on the loopback interface unless started with
  -allow-remote.
`

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck(envOr("GBX_LISTEN", "127.0.0.1:8080")))
	}
	listen := flag.String("listen", envOr("GBX_LISTEN", "127.0.0.1:8080"), "listen address (env GBX_LISTEN)")
	allowRemote := flag.Bool("allow-remote", os.Getenv("GBX_ALLOW_REMOTE") == "1", "allow a listen address other than loopback (env GBX_ALLOW_REMOTE=1)")
	dsn := flag.String("dsn", envOr("GBX_DSN", "gobreakx:gobreakx@tcp(127.0.0.1:3316)/gobreakx"), "MySQL DSN (env GBX_DSN)")
	data := flag.String("data", envOr("GBX_DATA", "data"), "data directory for uploads (env GBX_DATA)")
	demo := flag.Bool("seed", true, "create the demo organizations if the database is empty")
	ops := flag.String("ops-listen", os.Getenv("GBX_OPS_LISTEN"), "loopback address for runtime profiles, for platform administrators (env GBX_OPS_LISTEN); empty disables them")
	flag.Parse()

	fmt.Fprint(os.Stderr, warning)
	if err := checkListen(*listen, *allowRemote); err != nil {
		fmt.Fprintln(os.Stderr, "gobreakx:", err)
		os.Exit(2)
	}
	// The profiling listener is never allowed off loopback, whatever
	// -allow-remote says.
	if *ops != "" {
		if err := checkListen(*ops, false); err != nil {
			fmt.Fprintln(os.Stderr, "gobreakx: ops:", err)
			os.Exit(2)
		}
	}
	cfg, err := config(*data)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gobreakx:", err)
		os.Exit(2)
	}
	if err := run(*listen, *ops, *dsn, *demo, cfg); err != nil {
		slog.Error("server stopped", "err", err)
		os.Exit(1)
	}
}

// config reads the application settings from the environment. Keys that
// are not set are generated for this run: tokens and ticket codes then stop
// working after a restart.
func config(data string) (app.Config, error) {
	cfg := app.Config{
		DataDir:      data,
		BaseURL:      strings.TrimSuffix(envOr("GBX_BASE_URL", "http://localhost:8080"), "/"),
		PartnerFeeds: os.Getenv("GBX_PARTNER_FEEDS"),
		OIDC: auth.OIDCConfig{
			Issuer:       os.Getenv("GBX_OIDC_ISSUER"),
			ClientID:     os.Getenv("GBX_OIDC_CLIENT_ID"),
			ClientSecret: os.Getenv("GBX_OIDC_CLIENT_SECRET"),
			RedirectURL:  os.Getenv("GBX_OIDC_REDIRECT_URL"),
			Upstream:     os.Getenv("GBX_OIDC_UPSTREAM"),
		},
	}
	var err error
	if cfg.Key, err = keyFromEnv("GBX_KEY"); err != nil {
		return cfg, err
	}
	if cfg.PaymentSecret, err = keyFromEnv("GBX_PAYMENT_SECRET"); err != nil {
		return cfg, err
	}
	if v := os.Getenv("GBX_OUTBOUND_ALLOW"); v != "" {
		cfg.OutboundAllow = strings.Split(v, ",")
	}
	if addr := os.Getenv("GBX_SMTP"); addr != "" {
		cfg.Mailer = mail.SMTP{Addr: addr, From: envOr("GBX_MAIL_FROM", "Breakpoint Events <no-reply@example.org>")}
	}
	return cfg, nil
}

func keyFromEnv(name string) ([]byte, error) {
	if v := os.Getenv(name); v != "" {
		if len(v) < 32 {
			return nil, fmt.Errorf("%s must be at least 32 characters", name)
		}
		return []byte(v), nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	slog.Warn("generated a key for this run; set it to keep tokens valid across restarts", "env", name)
	return key, nil
}

// healthcheck asks the local server for /healthz (the container image has
// no shell or curl).
func healthcheck(listen string) int {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+port+"/healthz", nil)
	if err != nil {
		return 1
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// checkListen refuses non-loopback addresses unless allowRemote is set
// (the safe default for a training application).
func checkListen(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if allowRemote {
		return nil
	}
	if host == "localhost" {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return fmt.Errorf("listen address %q is not a loopback address; add -allow-remote to listen on it", addr)
	}
	return nil
}

func run(listen, ops, dsn string, demo bool, cfg app.Config) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	conn, err := db.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := db.Migrate(ctx, conn); err != nil {
		return fmt.Errorf("migrations: %w", err)
	}
	if demo {
		if err := seed.Demo(ctx, conn, app.SlidesDir(cfg.DataDir)); err != nil {
			return fmt.Errorf("seed: %w", err)
		}
	}
	cfg.DB = conn
	a, err := app.New(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = a.Close() }()
	go a.Jobs.Work(ctx, 2*time.Second)

	srv := &http.Server{
		Addr:              listen,
		Handler:           a,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	errc := make(chan error, 2)
	go func() { errc <- srv.ListenAndServe() }()
	slog.Info("listening", "addr", "http://"+listen)
	if ops != "" {
		opsSrv := &http.Server{Addr: ops, Handler: a.Ops, ReadHeaderTimeout: 5 * time.Second}
		go func() { errc <- opsSrv.ListenAndServe() }()
		defer func() { _ = opsSrv.Close() }()
		slog.Info("runtime profiles", "addr", "http://"+ops+"/debug/pprof/")
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
