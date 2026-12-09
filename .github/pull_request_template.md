## Summary
<!-- Briefly describe what this PR changes and why. -->

## Verification
- [ ] `go test -race -v ./... && go vet ./...`
- [ ] `GOOS=windows GOARCH=amd64 go vet ./...`
- [ ] `node npm/scripts/build.mjs --only-current && node npm/scripts/verify.mjs`
