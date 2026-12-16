# VA-MISC-01: Runtime profiles and metrics on the public listener

## Summary

The application imports `net/http/pprof` and `expvar` for performance work.
Importing them is enough to register their handlers on
`http.DefaultServeMux`. The route registry then forwards every `/debug/`
request to `http.DefaultServeMux`, with the public policy.

## Impact

Without signing in, anyone can read the server's command line and memory
statistics (`/debug/vars`, `/debug/pprof/cmdline`), the stack of every
goroutine (`/debug/pprof/goroutine?debug=2`), which shows internal function
names and sometimes values, and can start CPU profiles and execution traces
of chosen length. Long profiles keep the server busy, so this is also a
cheap way to slow it down.

## Where

`internal/app/debug.go`: the blank imports and `debugRoutes`, called from
`app.New` in `internal/app/app.go`.

## Exploitation

1. `GET /debug/pprof/` lists the available profiles.
2. `GET /debug/pprof/cmdline` returns the server's command line.
3. `GET /debug/vars` returns memory statistics and the command line as
   JSON.
4. `GET /debug/pprof/goroutine?debug=2` returns all goroutine stacks.

## Fix

The secure build does not import `net/http/pprof` or `expvar` and does not
mount `http.DefaultServeMux`. When profiles are needed, the standard pattern
is a separate `http.Server` with its own `ServeMux`, listening only on
loopback (or behind administrator authentication), so they never share the
public listener.
