# Jack's Camera Vault

Windows camera viewer and local recorder. Current baseline: v0.6.2.

- LDPlayer bridge: existing Vue990 playback, local AVI recording, clip rotation and storage limits.
- Direct HTTP/JPEG mode: experimental; not verified on the X5.
- Original-frame mode (option 3): uses Wireshark/Npcap on the Windows hotspot to decode JPEG frames from your own authorized active Vue990 session. No emulator screenshots. Offline decoder validated against X5 TCP and UDP captures; live capture integration is untested. Requires the vendor session to remain active. Independent P2P authentication is not implemented.

See README.txt for usage and limitations. Builds use Go 1.23; run `go test -race ./...` and `go vet ./...`.

The CI workflow tests and builds each PR. A new version on main can publish a Windows executable and SHA-256 checksum after the test/build jobs succeed. Existing releases are not overwritten. The executable is unsigned; check the checksum before running. Do not commit camera credentials, recordings, packet captures or vendor APKs. The app checks GitHub Releases and offers an explicit download-and-launch action. It verifies the named SHA-256 checksum, stages the new executable in the local user cache, and leaves the previous executable intact. Stop recording before updating. The checksum is not a digital signature. Footage stays local.
