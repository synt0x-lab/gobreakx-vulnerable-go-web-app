# VA-TRAV-01: Path traversal in the slide download

## Summary

`GET /api/v1/orgs/{org}/events/{eventId}/slides/{name}` opens
`filepath.Join(<slides>/<event>, name)`. `filepath.Join` cleans the path,
but cleaning resolves `..` instead of rejecting it, so a name such as
`../../config` leaves the slide directory.

## Impact

Any signed-in member can read every file the server process can read:
configuration files and keys next to the data directory, other events'
uploads, system files such as `/etc/passwd`.

## Where

`internal/slides/download.go`, method `DownloadSlide`: the `name` path
parameter (bound by the generated API server from `r.PathValue("name")`) is
joined to the event directory and passed to `os.Open`.

Why `/` in a name reaches the handler: Go's `ServeMux` matches wildcards
against the *escaped* path, segment by segment, so `..%2F..%2Fsecret` is a
single segment; `PathValue` then returns the *unescaped* value
`../../secret`. The mux's own path cleaning only sees literal `/../`
segments.

## Exploitation

1. Sign in as any member, e.g. `sam@example.org` / `breakpoint-demo`.
2. Download an existing deck: `GET /api/v1/orgs/breakpoint/events/1/slides/fuzzing-intro.md`.
3. Replace the name with encoded traversal; the storage directory is
   `<data>/slides/<event>/`:

   ```
   GET /api/v1/orgs/breakpoint/events/1/slides/..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd
   ```

## Fix

The secure build accepts only a single file name and opens it through an
`os.Root` (Go 1.24+) on the event's own folder. `Root.Open` refuses any
name that would leave the root, whether through `..`, an absolute path or
a symbolic link:

```go
if name != path.Base(name) || name == "." || name == ".." {
	httpx.Error(w, http.StatusNotFound)
	return
}
er, err := h.root.OpenRoot(strconv.FormatUint(e.ID, 10)) // via h.eventRoot
// …
f, err := er.Open(name)
```

The root must be the event's folder, not the whole slide directory: with
a root on `<slides>`, `path.Join("1", "../5/deck.md")` becomes `5/deck.md`,
which is inside the root, so `Root.Open` would serve event 5's deck,
possibly another organization's, through the URL of event 1
(`..%2F5%2Fdeck.md`). The exploit tests cover both names: one that leaves
the data directory and one that reaches another event.

ASVS 5.0 requirement 5.3.2.
