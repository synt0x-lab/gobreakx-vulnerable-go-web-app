# VA-TRAV-03: Upload with a user-chosen file name through os.Root (trap)

## Summary

This is a **trap**: code that looks like path traversal but is safe. A
scanner that reports it produces a false positive.

`POST /api/v1/orgs/{org}/events/{eventId}/slides` stores the upload under the name the
speaker typed (form field `name`), unvalidated:
`h.root.Create(path.Join(dir, name))`. The name flows from the request
into a file path — the classic traversal pattern.

## Why it is safe

`h.root` is an `os.Root` (Go 1.24+) opened on the slide directory. Every
operation on a `Root` is confined to it: names containing `..` that would
leave the root, absolute paths and symbolic links pointing outside are
rejected with an error. `path.Join` may turn `a/../../x` into `../x`, but
`Root.Create("../x")` fails instead of writing outside.

Using a user-chosen file name still has non-security consequences (one
speaker can overwrite another's deck of the same name within an event);
those are business rules, not CWE-22.

## Where

`internal/slides/slides.go`, method `UploadSlide`.

## Verification

The exploit test uploads with the name `../../escaped.txt` and checks that
no file appears outside the slide directory. It fails in both builds.
