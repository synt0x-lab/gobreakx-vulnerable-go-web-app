//go:build !secure

package events

import (
	"io"
	"net/http"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
)

// readUpload reads the uploaded CSV file.
func readUpload(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	// gbx:VA-EXC-03 sink
	data, err := io.ReadAll(r.Body)
	if err != nil {
		httpx.Error(w, http.StatusBadRequest)
		return nil, false
	}
	return data, true
}
