# Jack's Camera Vault

Windows camera viewer and local recorder. Current baseline: v0.6.0.

- LDPlayer bridge: existing Vue990 playback, local AVI recording, clip rotation and storage limits.
- Direct HTTP/JPEG mode: experimental; not verified on the X5.
- Independent P2P and headless Android SDK support are not implemented yet.

See README.txt for usage and limitations. Builds use Go 1.23; run `go test -race ./...` and `go vet ./...`.

The CI workflow tests and builds each PR. A new version on main can publish a Windows executable and SHA-256 checksum after the test/build jobs succeed. Existing releases are not overwritten. The executable is unsigned; check the checksum before running. Do not commit camera credentials, recordings, packet captures or vendor APKs. The app's manual update check uses GitHub Releases; footage stays local.
