//go:build secure

package events

import (
	"errors"
	"io"
	"net/http"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
)

// maxBulk is the largest CSV file: 500 events fit easily.
const maxBulk = 1 << 20

// readUpload reads the uploaded CSV file, at most maxBulk bytes: the whole
// body is held in memory, so its size must be bounded before it is read.
func readUpload(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	// gbx:VA-EXC-03 sink
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBulk))
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		httpx.Message(w, http.StatusRequestEntityTooLarge, "the file is larger than 1 MiB")
		return nil, false
	}
	if err != nil {
		httpx.Error(w, http.StatusBadRequest)
		return nil, false
	}
	return data, true
}
