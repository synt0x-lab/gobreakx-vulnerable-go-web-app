// Command partnersim stands in for the outside services of the development
// environment, which has no internet access:
//
//   - GET  /feeds/{name}  partner event feeds for "import from URL"
//   - POST /hooks         a webhook receiver that logs what it gets
//   - GET  /checkout      the payment provider's checkout page
//     (?ticket=<id>&amount=<cents>); paying sends a signed notification
//     with the amount to the application
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

// shopHost is the application's public address: where the browser returns to
// after paying, and the Host of the payment notification, which is sent over
// the internal network.
const shopHost = "localhost:8080"

var feeds = map[string]map[string]any{
	"rust-meetup.json": {
		"title": "Rust Meetup: Async in Practice", "venue": "Hall A", "capacity": 80,
		"summary":  "Executors, cancellation and the pitfalls of `select!`.",
		"startsAt": time.Now().UTC().AddDate(0, 0, 40).Truncate(24 * time.Hour).Add(18 * time.Hour),
	},
	"security-night.json": {
		"title": "Security Night", "venue": "Hall B", "capacity": 50,
		"summary":  "Threat modelling for small teams.",
		"startsAt": time.Now().UTC().AddDate(0, 0, 45).Truncate(24 * time.Hour).Add(18 * time.Hour),
	},
}

var checkout = template.Must(template.New("checkout").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Payment sandbox</title></head>
<body style="font: 16px system-ui; max-width: 30rem; margin: 3rem auto">
<h1>Payment sandbox</h1>
<p>Ticket #{{.Ticket}}: {{.Amount}} cents. No real payment takes place.</p>
<form method="post" action="/checkout">
<input type="hidden" name="ticket" value="{{.Ticket}}">
<input type="hidden" name="amount" value="{{.Amount}}">
<button name="status" value="paid">Pay</button>
<button name="status" value="failed">Decline</button>
</form></body></html>`))

func main() {
	listen := flag.String("listen", ":8090", "listen address")
	notify := flag.String("notify", os.Getenv("PARTNER_NOTIFY_URL"), "payment notification URL of the application (env PARTNER_NOTIFY_URL)")
	flag.Parse()
	secret := []byte(os.Getenv("PARTNER_PAYMENT_SECRET"))
	if len(secret) == 0 {
		slog.Error("PARTNER_PAYMENT_SECRET is not set")
		os.Exit(2)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /feeds/{name}", func(w http.ResponseWriter, r *http.Request) {
		f, ok := feeds[r.PathValue("name")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(f)
	})
	mux.HandleFunc("POST /hooks", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		slog.Info("webhook received", "signature", r.Header.Get("X-Signature"), "body", string(body))
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /checkout", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		_ = checkout.Execute(w, map[string]string{"Ticket": q.Get("ticket"), "Amount": q.Get("amount")})
	})
	mux.HandleFunc("POST /checkout", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.FormValue("ticket"), 10, 64)
		amount, aerr := strconv.ParseInt(r.FormValue("amount"), 10, 64)
		status := r.FormValue("status")
		if err != nil || aerr != nil || amount < 0 || status != "paid" && status != "failed" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := send(r.Context(), *notify, secret, id, amount, status); err != nil {
			slog.Error("payment notification", "err", err)
			http.Error(w, "the shop did not accept the notification", http.StatusBadGateway)
			return
		}
		http.Redirect(w, r, "http://"+shopHost+"/#/tickets", http.StatusSeeOther)
	})

	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); _ = srv.Shutdown(context.Background()) }()
	slog.Info("listening", "addr", *listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("server", "err", err)
		os.Exit(1)
	}
}

func send(ctx context.Context, url string, secret []byte, ticket, amount int64, status string) error {
	body, err := json.Marshal(map[string]any{"ticketId": ticket, "amountCents": amount, "status": status})
	if err != nil {
		return err
	}
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body)) //nolint:gosec // G704: URL from the operator's configuration
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Host = shopHost
	req.Header.Set("X-Signature", hex.EncodeToString(m.Sum(nil)))
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // G704: URL from the operator's configuration
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return errors.New(resp.Status)
	}
	return nil
}
