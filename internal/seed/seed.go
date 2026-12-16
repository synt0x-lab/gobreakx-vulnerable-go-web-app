// Package seed fills an empty database with demo data: two organizations,
// their members, events, a coupon, a ticket and a slide deck.
package seed

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/tickets"
)

// DemoPassword is the password of every demo account. The accounts exist
// only in local demo data.
const DemoPassword = "breakpoint-demo"

// User is a demo account: a member of Org with Role, or of no organization.
type User struct {
	Email, Name string
	Org         string
	Role        store.MembershipsRole
	Admin       bool
	Bio         string
}

// Users are the demo accounts; all addresses are example.org.
var Users = []User{
	{Email: "olivia@example.org", Name: "Olivia Owner", Org: "breakpoint", Role: store.MembershipsRoleOwner},
	{Email: "alice@example.org", Name: "Alice Organizer", Org: "breakpoint", Role: store.MembershipsRoleOrganizer},
	{
		Email: "sam@example.org", Name: "Sam Speaker", Org: "breakpoint", Role: store.MembershipsRoleSpeaker,
		Bio: "Sam builds observability tools for Go services and has spoken at meetups across Europe.\nTalk: Tracing without tears.",
	},
	{Email: "bob@example.org", Name: "Bob Attendee"},
	{Email: "carol@example.org", Name: "Carol Guild", Org: "gopher-guild", Role: store.MembershipsRoleOwner},
	{Email: "ada@example.org", Name: "Ada Admin", Admin: true},
}

type org struct{ slug, name string }

var orgs = []org{{"breakpoint", "Breakpoint Events"}, {"gopher-guild", "Gopher Guild"}}

type event struct {
	org, slug, title, summary, venue string
	days                             int
	published                        bool
	capacity, price                  uint32
}

var events = []event{
	{"breakpoint", "go-fuzzing", "Go Meetup: Fuzzing in Practice", "Two talks on **native Go fuzzing** and corpus management.\n\n- Writing your first fuzz target\n- Keeping a useful seed corpus", "Hall A", 14, true, 60, 0},
	{"breakpoint", "frontend-night", "Frontend Night", "Signals, server components and the cost of hydration.", "Hall B", 28, true, 40, 0},
	{"breakpoint", "breakpoint-conf-2027", "Breakpoint Conf 2027", "Our one-day community conference. Use the code from your meetup badge for a discount.", "Main Stage", 60, true, 300, 4900},
	{"breakpoint", "speaker-dinner", "Speaker dinner", "Internal planning, not announced yet.", "Bistro 9", 59, false, 20, 0},
	{"gopher-guild", "hack-night", "Gopher Guild Hack Night", "Bring a laptop and a half-finished side project.", "Guild Hall", 21, true, 30, 0},
	{"gopher-guild", "budget-review", "Guild budget review", "Board only.", "Guild Office", 35, false, 8, 0},
}

// Demo creates the demo data unless the database has an organization.
// slidesDir receives a sample deck for the first event.
func Demo(ctx context.Context, db *sql.DB, slidesDir string) error {
	q := store.New(db)
	var n int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM orgs").Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	orgIDs := map[string]uint64{}
	for _, o := range orgs {
		id, err := q.CreateOrg(ctx, store.CreateOrgParams{Slug: o.slug, Name: o.name})
		if err != nil {
			return err
		}
		orgIDs[o.slug] = uint64(id) //nolint:gosec // G115: AUTO_INCREMENT id
	}
	hash, err := auth.HashPassword(DemoPassword)
	if err != nil {
		return err
	}
	userIDs := map[string]uint64{}
	for _, u := range Users {
		id, err := q.CreateUser(ctx, store.CreateUserParams{Email: u.Email, Name: u.Name, PasswordHash: hash, PlatformAdmin: u.Admin})
		if err != nil {
			return err
		}
		userIDs[u.Email] = uint64(id) //nolint:gosec // G115: AUTO_INCREMENT id
		if u.Bio != "" {
			if err := q.SetBio(ctx, store.SetBioParams{Bio: u.Bio, ID: userIDs[u.Email]}); err != nil {
				return err
			}
		}
		if u.Org != "" {
			if err := q.AddMembership(ctx, store.AddMembershipParams{OrgID: orgIDs[u.Org], UserID: userIDs[u.Email], Role: u.Role}); err != nil {
				return err
			}
		}
	}
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(18 * time.Hour)
	eventIDs := make([]uint64, len(events))
	for i, e := range events {
		id, err := q.CreateEvent(ctx, store.CreateEventParams{
			OrgID: orgIDs[e.org], Slug: e.slug, Title: e.title, Summary: e.summary, Venue: e.venue,
			StartsAt: day.AddDate(0, 0, e.days), Published: e.published, Capacity: e.capacity, PriceCents: e.price,
		})
		if err != nil {
			return err
		}
		eventIDs[i] = uint64(id) //nolint:gosec // G115: AUTO_INCREMENT id
	}
	if err := q.CreateCoupon(ctx, store.CreateCouponParams{EventID: eventIDs[2], Code: "MEETUP-FRIENDS", DiscountPct: 50}); err != nil {
		return err
	}
	// Free tickets for the speakers' guests; three in total.
	if err := q.CreateCoupon(ctx, store.CreateCouponParams{EventID: eventIDs[2], Code: "SPEAKER-GUEST", DiscountPct: 100, MaxUses: 3}); err != nil {
		return err
	}
	if _, err := q.CreateTicket(ctx, store.CreateTicketParams{
		Reference: tickets.NewReference(), EventID: eventIDs[0], UserID: userIDs["bob@example.org"], HolderName: "Bob Attendee",
		Status: store.TicketsStatusPaid, CreatedAt: time.Now().UTC(),
	}); err != nil {
		return err
	}
	if err := q.SetSold(ctx, store.SetSoldParams{Sold: 1, ID: eventIDs[0]}); err != nil {
		return err
	}
	if err := sampleDeck(ctx, q, slidesDir, eventIDs[0], userIDs["sam@example.org"]); err != nil {
		return fmt.Errorf("sample deck: %w", err)
	}
	return nil
}

func sampleDeck(ctx context.Context, q *store.Queries, slidesDir string, eventID, speaker uint64) error {
	const name = "fuzzing-intro.md"
	body := []byte("# Fuzzing in Practice\n\n- go test -fuzz\n- seed corpus in testdata/fuzz\n")
	dir := filepath.Join(slidesDir, strconv.FormatUint(eventID, 10))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
		return err
	}
	return q.CreateSlide(ctx, store.CreateSlideParams{EventID: eventID, Name: name, Size: int64(len(body)), UploadedBy: speaker, CreatedAt: time.Now().UTC()})
}
