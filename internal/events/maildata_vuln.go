//go:build !secure

package events

import (
	"context"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// confirmationData is what a confirmation template sees: the ticket's
// fields, and the event with a handle on the data layer, so that
// organizers can add more about their event, for example
//
//	{{range .Store.ListSlides .Ctx .Event.ID}}- {{.Name}}
//	{{end}}
type confirmationData struct {
	mailFields
	Event store.Event
	Store *store.Queries
	Ctx   context.Context
}

func (h *Handler) mailData(ctx context.Context, e store.Event, f mailFields) any {
	// gbx:VA-SSTI-01 hop1
	return confirmationData{mailFields: f, Event: e, Store: h.q, Ctx: ctx}
}
