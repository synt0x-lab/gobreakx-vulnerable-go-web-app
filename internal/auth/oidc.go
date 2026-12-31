package auth

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/audit"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// OIDCConfig configures sign-in with an OpenID Connect provider.
type OIDCConfig struct {
	// Issuer is the provider's issuer URL as browsers see it.
	Issuer       string
	ClientID     string
	ClientSecret string
	// RedirectURL is this application's callback URL.
	RedirectURL string
	// Upstream, when set, is where requests below the issuer's path are
	// forwarded: the development provider runs on an internal network and
	// is reached through the application.
	Upstream string
}

const stateCookie = "oidc_state"

type oidcClient struct {
	cfg      OIDCConfig
	mu       sync.Mutex
	verifier *oidc.IDTokenVerifier
	// bearer verifies ID tokens sent as bearer tokens.
	bearer *oidc.IDTokenVerifier
	oauth  *oauth2.Config
}

// setup discovers the provider on first use, so that the application
// starts even when the provider is not up yet.
func (c *oidcClient) setup(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.verifier != nil {
		return nil
	}
	p, err := oidc.NewProvider(ctx, c.cfg.Issuer)
	if err != nil {
		return err
	}
	c.verifier = p.Verifier(&oidc.Config{ClientID: c.cfg.ClientID})
	c.bearer = p.Verifier(bearerConfig(c.cfg.ClientID))
	c.oauth = &oauth2.Config{
		ClientID: c.cfg.ClientID, ClientSecret: c.cfg.ClientSecret, RedirectURL: c.cfg.RedirectURL,
		Endpoint: p.Endpoint(), Scopes: []string{oidc.ScopeOpenID, "email", "profile"},
	}
	return nil
}

// Register adds the browser routes of the OIDC sign-in, if configured.
func (s *Service) Register(r *httpx.Routes) error {
	if s.oidc == nil {
		return nil
	}
	r.Handle("GET /auth/oidc/login", httpx.Public, s.oidcLogin)
	r.Handle("GET /auth/oidc/callback", httpx.Public, s.oidcCallback)
	if s.oidc.cfg.Upstream != "" {
		issuer, err := url.Parse(s.oidc.cfg.Issuer)
		if err != nil {
			return err
		}
		up, err := url.Parse(s.oidc.cfg.Upstream)
		if err != nil {
			return err
		}
		proxy := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(up)
			pr.SetXForwarded()
			pr.Out.Host = pr.In.Host
		}}
		r.Handle(issuer.Path+"/", httpx.Public, proxy.ServeHTTP)
	}
	return nil
}

func (s *Service) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if err := s.oidc.setup(r.Context()); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	state, err := randomToken()
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: stateCookie, Value: state, Path: "/auth/oidc/", MaxAge: 600, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, s.oidc.oauth.AuthCodeURL(state), http.StatusFound)
}

func (s *Service) oidcCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := s.oidc.setup(ctx); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	c, err := r.Cookie(stateCookie)
	if err != nil || !compareSig(c.Value, r.URL.Query().Get("state")) {
		httpx.Error(w, http.StatusBadRequest)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: stateCookie, Path: "/auth/oidc/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	tok, err := s.oidc.oauth.Exchange(ctx, r.URL.Query().Get("code"))
	if err != nil {
		httpx.Error(w, http.StatusUnauthorized)
		return
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok {
		httpx.Error(w, http.StatusUnauthorized)
		return
	}
	idt, err := s.oidc.verifier.Verify(ctx, raw)
	if err != nil {
		httpx.Error(w, http.StatusUnauthorized)
		return
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}
	if err := idt.Claims(&claims); err != nil {
		httpx.Error(w, http.StatusUnauthorized)
		return
	}
	id, err := s.oidcUser(ctx, idt.Subject, claims.Email, claims.EmailVerified, claims.Name)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	if id == 0 {
		httpx.Message(w, http.StatusForbidden, "the identity provider did not confirm the e-mail address")
		return
	}
	if err := s.startSession(w, r, store.User{ID: id}); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

// verifySSOToken returns the linked account of an ID token from the
// identity provider: scripts and the command-line client may send the ID
// token of the user's SSO sign-in as a bearer token instead of creating an
// API token.
func (s *Service) verifySSOToken(ctx context.Context, raw string) (uint64, bool) {
	if s.oidc == nil || s.oidc.setup(ctx) != nil {
		return 0, false
	}
	// gbx:VA-JWT-02 source
	idt, err := s.oidc.bearer.Verify(ctx, raw)
	if err != nil {
		return 0, false
	}
	u, err := s.q.GetUserByOIDC(ctx, sql.NullString{String: idt.Subject, Valid: true})
	if err != nil {
		return 0, false
	}
	return u.ID, true
}

// oidcUser finds the account of an OIDC subject: linked before, or matched
// by a verified e-mail address, or created. It returns 0 when the address
// is not verified.
func (s *Service) oidcUser(ctx context.Context, subject, email string, verified bool, name string) (uint64, error) {
	sub := sql.NullString{String: subject, Valid: true}
	u, err := s.q.GetUserByOIDC(ctx, sub)
	if err == nil {
		return u.ID, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if !verified || email == "" {
		return 0, nil
	}
	u, err = s.q.GetUserByEmail(ctx, email)
	var id uint64
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if name == "" {
			name = email
		}
		n, err := s.q.CreateUser(ctx, store.CreateUserParams{Email: email, Name: name})
		if err != nil {
			return 0, err
		}
		id = uint64(n) //nolint:gosec // G115: AUTO_INCREMENT id
	case err != nil:
		return 0, err
	default:
		id = u.ID
	}
	if err := s.q.LinkOIDC(ctx, store.LinkOIDCParams{OidcSubject: sub, ID: id}); err != nil {
		return 0, err
	}
	audit.Log(ctx, s.q, id, 0, "oidc.linked", map[string]any{"subject": subject})
	return id, nil
}
