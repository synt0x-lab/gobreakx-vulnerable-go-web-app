# VA-MISC-05: Runtime profiles on a separate loopback listener (trap)

## Summary

`opsHandler` registers the `net/http/pprof` handlers: CPU and heap profiles,
execution traces and the process command line. Debug endpoints like these
are a common finding of scanners and reviewers, because profiles reveal
internals, a long CPU profile or trace loads the server, and the command
line can contain configuration.

## Why it is safe

Three independent controls keep the profiles away from users:

- the handlers are on a mux of their own, not on `http.DefaultServeMux`,
  so they do not appear on the application's listener by accident;
- `cmd/gobreakx` serves the mux only when `GBX_OPS_LISTEN` is set, and
  refuses any address that is not loopback, even when `-allow-remote` is
  given for the main listener;
- every request goes through the `Admin` policy: without a session or API
  token the answer is `401`, for other users `403`.

## Where

`internal/app/ops.go`, `opsHandler`, served by `run` in
`cmd/gobreakx/main.go`.

## Verification

Start the server with `GBX_OPS_LISTEN=0.0.0.0:6060`: it refuses to start.
With `127.0.0.1:6060`, `GET /debug/pprof/cmdline` answers `401` without
credentials and `403` for `bob@example.org` or `alice@example.org`.
