# VA-TRAV-03: Upload with a user-chosen file name through os.Root (trap)

## Summary

This is a **trap**: code that looks like path traversal but is safe. A
scanner that reports it produces a false positive.

`POST /api/v1/orgs/{org}/events/{eventId}/slides` stores the upload under the name the
speaker typed (form field `name`), unvalidated:
`er.Create(name)`. The name flows from the request into a file path — the
classic traversal pattern.

## Why it is safe

`er` is an `os.Root` (Go 1.24+) opened on the event's own folder
(`<slides>/<event>/`, through `h.eventRoot`). Every operation on a `Root`
is confined to it: names containing `..` that would leave the root,
absolute paths and symbolic links pointing outside are rejected with an
error. `Root.Create("../5/deck.pdf")` fails instead of writing into
another event's folder.

The root has to be the event's folder. A root on the whole slide directory
with `path.Join(<event>, name)` would let `../5/deck.pdf` through:
`path.Join` turns it into `5/deck.pdf`, which is inside that root, and the
upload would overwrite a deck of event 5, possibly another organization's.

Using a user-chosen file name still has non-security consequences (one
speaker can overwrite another's deck of the same name within an event);
those are business rules, not CWE-22.

## Where

`internal/slides/slides.go`, method `UploadSlide`.

## Verification

The exploit tests upload with the name `../../escaped.txt` and check that
no file appears outside the slide directory, and with `../5/deck.pdf` and
check that event 5's existing deck is unchanged. Both fail in both builds.
