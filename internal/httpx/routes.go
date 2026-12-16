package httpx

import (
	"fmt"
	"net/http"
	"sort"
)

// Policy is the access rule of a route. Every route must name one; there is
// no default.
type Policy int

const (
	// Public routes need no sign-in.
	Public Policy = iota + 1
	// User routes need a signed-in user.
	User
	// Member routes need a member of the organization in the {org} path
	// segment, in any role.
	Member
	// Speaker routes need a speaker, organizer or owner of {org}.
	Speaker
	// Organizer routes need an organizer or owner of {org}.
	Organizer
	// Admin routes need a platform administrator.
	Admin
	// Owner routes need the owner of {org}.
	Owner
)

var policyNames = map[Policy]string{
	Public: "public", User: "user", Member: "member", Speaker: "speaker", Organizer: "organizer", Admin: "admin", Owner: "owner",
}

func (p Policy) String() string {
	if s, ok := policyNames[p]; ok {
		return s
	}
	return fmt.Sprintf("Policy(%d)", int(p))
}

// OrgScoped reports whether the policy needs the {org} path segment.
func (p Policy) OrgScoped() bool { return p == Member || p == Speaker || p == Organizer || p == Owner }

// Guard wraps a handler so that it only runs when the policy holds.
type Guard func(Policy, http.Handler) http.Handler

// Routes is the route registry: a ServeMux that only accepts routes with an
// explicit policy, and remembers them for tests and documentation.
type Routes struct {
	mux      *http.ServeMux
	guard    Guard
	policies map[string]Policy
}

// NewRoutes returns an empty registry that enforces policies with guard.
func NewRoutes(guard Guard) *Routes {
	return &Routes{mux: http.NewServeMux(), guard: guard, policies: map[string]Policy{}}
}

// Handle registers h for pattern under policy p.
func (r *Routes) Handle(pattern string, p Policy, h http.HandlerFunc) {
	if _, ok := policyNames[p]; !ok {
		panic(fmt.Sprintf("route %q: unknown policy %v", pattern, p))
	}
	if _, dup := r.policies[pattern]; dup {
		panic(fmt.Sprintf("route %q registered twice", pattern))
	}
	r.policies[pattern] = p
	r.mux.Handle(pattern, r.guard(p, h))
}

// Policies returns the registered patterns and their policies, sorted.
func (r *Routes) Policies() []string {
	out := make([]string, 0, len(r.policies))
	for p, pol := range r.policies {
		out = append(out, p+" "+pol.String())
	}
	sort.Strings(out)
	return out
}

// ServeHTTP dispatches to the registered routes.
func (r *Routes) ServeHTTP(w http.ResponseWriter, req *http.Request) { r.mux.ServeHTTP(w, req) }

// Table registers generated routes: every pattern the generated server
// registers must have an entry in the policy table, and every entry must be
// used. Both mistakes panic at startup, so a test catches them.
type Table struct {
	routes   *Routes
	policies map[string]Policy
	used     map[string]bool
}

// NewTable returns a registrar for generated routes.
func NewTable(r *Routes, policies map[string]Policy) *Table {
	return &Table{routes: r, policies: policies, used: map[string]bool{}}
}

// HandleFunc implements the generated server's ServeMux interface.
func (t *Table) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	p, ok := t.policies[pattern]
	if !ok {
		panic(fmt.Sprintf("generated route %q has no policy", pattern))
	}
	t.used[pattern] = true
	t.routes.Handle(pattern, p, h)
}

// ServeHTTP is never used: the generated server only registers routes.
func (t *Table) ServeHTTP(w http.ResponseWriter, r *http.Request) { t.routes.ServeHTTP(w, r) }

// Check panics if a policy entry has no generated route.
func (t *Table) Check() {
	for p := range t.policies {
		if !t.used[p] {
			panic(fmt.Sprintf("policy for %q, but no such generated route", p))
		}
	}
}
