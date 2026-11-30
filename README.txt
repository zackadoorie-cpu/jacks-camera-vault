Jack's Camera Vault v0.6.0 — Direct Connection Experiment

Launch, choose 1 for direct local JPEG testing (no LDPlayer) or 2 for the existing emulator bridge. In mode 1, default IP 192.168.137.115, TCP 81, /snapshot.cgi. Click Test TCP port first. If it succeeds, click Start live view. Enter only your camera's actual credentials if needed. HTTP is not encrypted; use only your trusted isolated LAN. Credentials are not persisted or logged. No redirects, external IPs, cloud calls (except explicit update check), password guessing, firmware changes or vendor libraries. Direct mode is one JPEG snapshot/first multipart frame per request, one second minimum interval, not a persistent raw camera stream. X5 compatibility not confirmed. If port fails, use option 2; headless SDK investigation is still needed.

Bridge mode instructions:

Close the old launcher. Keep Vue990 on the live feed in LDPlayer, start the new EXE, click Start live view, crop if needed, then Start recording. Stop & save finalizes the current clip. Clips automatically rotate at 10 minutes or approximately 512 MiB. The recorder stops before exceeding a 10 GiB budget for CameraVault AVI and partial files in %USERPROFILE%\Videos\Camera Vault. No automatic deletions. Other disk usage is not included; disk-full errors stop recording. Never run multiple recorder instances simultaneously. Keep the launcher open. Recording is video-only, sampled from the emulator, not a native camera stream. Do not switch away from the live feed; foreground checks stop on other apps but cannot distinguish all Vue990 screens. Forced shutdown can leave partial files.

Updates: manual Check GitHub updates queries the planned public repository zackadoorie-cpu/jacks-camera-vault for a stable release with an EXE and SHA256SUMS.txt. The repository must first be created and populated; private repositories need a separate authenticated release distribution approach. No automatic download or execution. Verify the downloaded EXE using Get-FileHash -Algorithm SHA256 and compare to SHA256SUMS.txt before running. No footage or camera credentials are uploaded by this application. Google Drive can archive release packages separately.

Repository setup: create an empty dedicated GitHub repository, extract the source ZIP including .github/workflows/build.yml, commit and push to main. The workflow runs tests and builds a Windows artifact. After reviewing the green build, push a version tag matching updates.go to publish an EXE and SHA256SUMS.txt. Do not upload captures, APKs, recordings, or credentials. The workflow has not been run on GitHub yet.

Build: Go 1.23, no external modules. go test -race ./...; go vet ./...; GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" .
Unsigned EXE. Local tests use simulated ADB input; physical runtime verification is pending.


v0.6.2 original-frame mode: choose 3, confirm your own private camera IP, type YES. Requires Wireshark/Npcap and Windows mobile hotspot at 192.168.137.1. Open an authorized live camera session in Vue990 on a device using that hotspot. Only original JPEG frames from the specified source IP are decoded; no packet file saved, no login commands or authentication bypass. No audio. Windows live capture unverified. Exit the launcher to stop capture. If mode 3 fails, mode 2 remains available.
