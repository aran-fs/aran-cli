# Contributing to aran-cli

Contributions to `aran-cli` and the https://aran.ivjn.us website are welcome!

## Local Verification

Before opening a pull request, run:

```bash
# Go tests with race detector + static checks
go test -race -v ./...
go vet ./...

# Windows cross-compilation check
GOOS=windows GOARCH=amd64 go vet ./...
GOOS=windows GOARCH=amd64 go build -o /tmp/aran-win.exe ./cmd/aran-cli && rm -f /tmp/aran-win.exe

# npm launcher build & end-to-end smoke test
node npm/scripts/build.mjs --only-current
node npm/scripts/verify.mjs
```

When bumping the client version, keep `cmd/aran-cli/main.go` (`var version`), `npm/aran-cli/package.json`, and `npm/aran-cli-slim/package.json` aligned.
