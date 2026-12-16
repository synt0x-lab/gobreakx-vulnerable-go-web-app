module github.com/synt0x-lab/gobreakx-vulnerable-go-web-app

go 1.27

require (
	github.com/coreos/go-oidc/v3 v3.12.0
	github.com/go-sql-driver/mysql v1.10.2
	// gbx:VA-DEP-01 sink
	github.com/golang-jwt/jwt/v5 v5.2.1
	github.com/oapi-codegen/runtime v1.9.1
	github.com/pressly/goose/v3 v3.27.3
	github.com/yuin/goldmark v1.8.7
	// gbx:VA-DEP-02 sink
	golang.org/x/oauth2 v0.26.0
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/apapsch/go-jsonmerge/v2 v2.0.0 // indirect
	// gbx:VA-DEP-03 sink
	github.com/go-jose/go-jose/v4 v4.0.4 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mfridman/interpolate v0.0.2 // indirect
	github.com/sethvargo/go-retry v0.5.0 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
)
