// Package slides stores speakers' slide decks per event.
package slides

import (
	"database/sql"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"strconv"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

const maxUpload = 20 << 20

// Handler serves /api/v1/orgs/{org}/events/{eventId}/slides.
type Handler struct {
	q    *store.Queries
	dir  string
	root *os.Root
}

// New returns the slides handler storing files below dir.
func New(db *sql.DB, dir string) (*Handler, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &Handler{q: store.New(db), dir: dir, root: root}, nil
}

// Close releases the storage directory.
func (h *Handler) Close() error { return h.root.Close() }

// event resolves {eventId} to an event of the organization in the path,
// answering 404 otherwise.
func (h *Handler) event(w http.ResponseWriter, r *http.Request, eventID api.EventId) (store.Event, bool) {
	m, _ := auth.MembershipFrom(r.Context())
	e, err := h.q.GetEvent(r.Context(), store.GetEventParams{ID: uint64(eventID), OrgID: m.OrgID}) //nolint:gosec // G115: compared with AUTO_INCREMENT ids only
	if errors.Is(err, sql.ErrNoRows) {
		httpx.Error(w, http.StatusNotFound)
		return store.Event{}, false
	}
	if err != nil {
		httpx.Internal(w, r, err)
		return store.Event{}, false
	}
	return e, true
}

// eventRoot opens the event's own folder below the slide directory as a
// root, creating it first if create is set. Names are resolved inside that
// folder only, so "../<other event>/<file>" cannot reach another event's
// files.
func (h *Handler) eventRoot(eventID uint64, create bool) (*os.Root, error) {
	dir := strconv.FormatUint(eventID, 10)
	if create {
		if err := h.root.MkdirAll(dir, 0o750); err != nil {
			return nil, err
		}
	}
	return h.root.OpenRoot(dir)
}

// ListSlides handles GET /api/v1/orgs/{org}/events/{eventId}/slides.
func (h *Handler) ListSlides(w http.ResponseWriter, r *http.Request, _ api.Org, eventID api.EventId) {
	e, ok := h.event(w, r, eventID)
	if !ok {
		return
	}
	rows, err := h.q.ListSlides(r.Context(), e.ID)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	out := make([]api.Slide, 0, len(rows))
	for _, s := range rows {
		out = append(out, api.Slide{Name: s.Name, Size: s.Size, Uploaded: s.CreatedAt})
	}
	httpx.JSON(w, http.StatusOK, out)
}

// UploadSlide handles POST /api/v1/orgs/{org}/events/{eventId}/slides: it
// stores a deck under the name the speaker chose (form field "name",
// defaulting to the uploaded file's name).
func (h *Handler) UploadSlide(w http.ResponseWriter, r *http.Request, _ api.Org, eventID api.EventId) {
	u, _ := auth.UserFrom(r.Context())
	e, ok := h.event(w, r, eventID)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
	src, hdr, err := r.FormFile("file")
	if err != nil {
		httpx.Error(w, http.StatusBadRequest)
		return
	}
	defer func() { _ = src.Close() }()
	// gbx:VA-TRAV-03 source
	name := r.FormValue("name")
	if name == "" {
		name = hdr.Filename
	}
	er, err := h.eventRoot(e.ID, true)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	defer func() { _ = er.Close() }()
	// gbx:VA-TRAV-03 sink
	dst, err := er.Create(name)
	if err != nil {
		httpx.Error(w, http.StatusBadRequest)
		return
	}
	n, err := io.Copy(dst, src)
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	if err := h.q.CreateSlide(r.Context(), store.CreateSlideParams{
		EventID: e.ID, Name: name, Size: n, UploadedBy: u.ID, CreatedAt: time.Now().UTC(),
	}); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, api.Slide{Name: name, Size: n, Uploaded: time.Now().UTC()})
}

// serve sends an opened slide file as a download.
func serve(w http.ResponseWriter, r *http.Request, name string, f *os.File) {
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		httpx.Error(w, http.StatusNotFound)
		return
	}
	httpx.NoStore(w)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(name)}))
	http.ServeContent(w, r, "", info.ModTime(), f)
}
