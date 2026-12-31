// Package auth signs users in (password, OIDC, API token), resolves the
// signed-in user and organization membership of a request, and enforces the
// route policies.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/jobs"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// CookieName is the session cookie.
const CookieName = "session"

const sessionTTL = 12 * time.Hour

// User is the signed-in user of a request.
type User struct {
	ID            uint64
	Email         string
	Name          string
	PlatformAdmin bool
}

// Membership is the signed-in user's role in the organization of an
// organization-scoped route.
type Membership struct {
	OrgID uint64
	Slug  string
	Name  string
	Role  store.MembershipsRole
}

type (
	userKey       struct{}
	membershipKey struct{}
)

// UserFrom returns the signed-in user; ok is false on public routes.
func UserFrom(ctx context.Context) (*User, bool) {
	u, ok := ctx.Value(userKey{}).(*User)
	return u, ok
}

// MembershipFrom returns the membership on organization-scoped routes.
func MembershipFrom(ctx context.Context) (*Membership, bool) {
	m, ok := ctx.Value(membershipKey{}).(*Membership)
	return m, ok
}

// Config configures the service.
type Config struct {
	// Key signs API tokens and check-in codes. At least 32 bytes.
	Key []byte
	// BaseURL is the public URL of the application, used in e-mail links.
	BaseURL string
	// OIDC enables sign-in with an OpenID Connect provider when Issuer is set.
	OIDC OIDCConfig
}

// Service signs users in and out and resolves sessions.
type Service struct {
	q           *store.Queries
	credentials credentials
	jobs        *jobs.Queue
	cfg         Config
	now         func() time.Time
	// dummyHash is verified when the e-mail address is unknown, so that
	// both cases take the same time.
	dummyHash string
	oidc      *oidcClient
}

// NewService returns the authentication service.
func NewService(db *sql.DB, jq *jobs.Queue, cfg Config) (*Service, error) {
	if len(cfg.Key) < 32 {
		return nil, errors.New("auth: key must be at least 32 bytes")
	}
	h, err := HashPassword("unused dummy password")
	if err != nil {
		return nil, err
	}
	s := &Service{q: store.New(db), credentials: newCredentials(db), jobs: jq, cfg: cfg, now: time.Now, dummyHash: h}
	if cfg.OIDC.Issuer != "" {
		s.oidc = &oidcClient{cfg: cfg.OIDC}
	}
	return s, nil
}

// derive returns a key for one purpose, derived from the configured key.
func (s *Service) derive(purpose string) []byte {
	m := hmac.New(sha256.New, s.cfg.Key)
	m.Write([]byte(purpose))
	return m.Sum(nil)
}

func tokenHash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

func randomToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// Guard enforces a route policy (httpx.Guard).
func (s *Service) Guard(p httpx.Policy, next http.Handler) http.Handler {
	if p == httpx.Public {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := s.authenticate(r)
		if err != nil {
			httpx.Internal(w, r, err)
			return
		}
		if u == nil {
			httpx.Error(w, http.StatusUnauthorized)
			return
		}
		ctx := context.WithValue(r.Context(), userKey{}, u)
		switch {
		case p == httpx.Admin:
			if !u.PlatformAdmin {
				httpx.Error(w, http.StatusForbidden)
				return
			}
		case p.OrgScoped():
			row, err := s.q.GetMembership(ctx, store.GetMembershipParams{Slug: r.PathValue("org"), UserID: u.ID})
			if errors.Is(err, sql.ErrNoRows) {
				httpx.Error(w, http.StatusNotFound)
				return
			}
			if err != nil {
				httpx.Internal(w, r, err)
				return
			}
			if !allowed(p, row.Role) {
				httpx.Error(w, http.StatusForbidden)
				return
			}
			ctx = context.WithValue(ctx, membershipKey{}, &Membership{OrgID: row.OrgID, Slug: row.Slug, Name: row.Name, Role: row.Role})
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func allowed(p httpx.Policy, role store.MembershipsRole) bool {
	switch p {
	case httpx.Member:
		return true
	case httpx.Speaker:
		return role != ""
	case httpx.Organizer:
		return role == store.MembershipsRoleOrganizer || role == store.MembershipsRoleOwner
	case httpx.Owner:
		return role == store.MembershipsRoleOwner
	default:
		return false
	}
}

// authenticate returns the user of a bearer token or session cookie, or nil.
func (s *Service) authenticate(r *http.Request) (*User, error) {
	var (
		row store.User
		err error
	)
	if h := r.Header.Get("Authorization"); h != "" {
		token, ok := strings.CutPrefix(h, "Bearer ")
		if !ok {
			return nil, nil
		}
		row, ok, err = s.apiTokenUser(r.Context(), token)
		if !ok {
			var id uint64
			if id, ok = s.verifySSOToken(r.Context(), token); !ok {
				return nil, nil
			}
			row, err = s.q.GetUser(r.Context(), id)
		}
	} else {
		c, cerr := r.Cookie(CookieName)
		if cerr != nil {
			return nil, nil
		}
		row, err = s.q.GetSessionUser(r.Context(), store.GetSessionUserParams{TokenHash: tokenHash(c.Value), ExpiresAt: s.now().UTC()})
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &User{ID: row.ID, Email: row.Email, Name: row.Name, PlatformAdmin: row.PlatformAdmin}, nil
}

// startSession creates a session for u and sets its cookie.
func (s *Service) startSession(w http.ResponseWriter, r *http.Request, u store.User) error {
	token, err := s.sessionToken(r)
	if err != nil {
		return err
	}
	if err := s.credentials.saveSession(r.Context(), tokenHash(token), u, s.now().UTC().Add(sessionTTL)); err != nil {
		return err
	}
	// gbx:VA-MISC-02 hop1
	http.SetCookie(w, sessionCookie(token, int(sessionTTL.Seconds())))
	return nil
}
