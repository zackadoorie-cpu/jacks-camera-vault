package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const maxUpdateBytes int64 = 64 << 20

func updateRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Port() != "" {
		return errors.New("Untrusted release redirect")
	}
	switch req.URL.Hostname() {
	case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com", "github-releases.githubusercontent.com":
		return nil
	default:
		return errors.New("Untrusted release redirect")
	}
}

func releaseBody(ctx context.Context, client *http.Client, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil { return nil, err }
	req.Header.Set("User-Agent", "JacksCameraVault/"+version)
	res, err := client.Do(req)
	if err != nil { return nil, errors.New("Release download failed; try again or use GitHub Releases") }
	if res.StatusCode != 200 {
		res.Body.Close()
		return nil, fmt.Errorf("Release download returned HTTP %d", res.StatusCode)
	}
	return res.Body, nil
}

func checksumFor(data []byte, name string) (string, error) {
	var found string
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.Fields(line)
		if len(parts) != 2 || strings.TrimPrefix(parts[1], "*") != name { continue }
		if found != "" || len(parts[0]) != 64 { return "", errors.New("Invalid or duplicate executable checksum") }
		if _, err := hex.DecodeString(parts[0]); err != nil { return "", errors.New("Invalid executable checksum") }
		found = strings.ToLower(parts[0])
	}
	if found == "" { return "", errors.New("Executable checksum missing from release") }
	return found, nil
}

// stageRelease verifies the exact named asset before it becomes executable.
// root is local user storage, not the current executable directory.
func stageRelease(ctx context.Context, client *http.Client, base, name, root string) (path string, err error) {
	if filepath.Base(name) != name || !strings.HasSuffix(name, "-win-x64.exe") { return "", errors.New("Invalid release filename") }
	sum, err := releaseBody(ctx, client, base+"/SHA256SUMS.txt")
	if err != nil { return "", err }
	data, err := io.ReadAll(io.LimitReader(sum, 16385))
	sum.Close()
	if err != nil || len(data) > 16384 { return "", errors.New("Invalid checksum download") }
	expected, err := checksumFor(data, name)
	if err != nil { return "", err }
	if err = os.MkdirAll(root, 0700); err != nil { return "", err }
	dir, err := os.MkdirTemp(root, "release-")
	if err != nil { return "", err }
	defer func(){ if err != nil { os.RemoveAll(dir) } }()
	dst := filepath.Join(dir, name)
	body, err := releaseBody(ctx, client, base+"/"+name)
	if err != nil { return "", err }
	defer body.Close()
	out, err := os.OpenFile(dst+".part", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil { return "", err }
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out,h), io.LimitReader(body, maxUpdateBytes+1))
	closeErr := out.Close()
	if err != nil || closeErr != nil || n < 2 || n > maxUpdateBytes { return "", errors.New("Incomplete or oversized executable download") }
	if hex.EncodeToString(h.Sum(nil)) != expected { return "", errors.New("Update checksum mismatch; nothing launched") }
	probe, err := os.Open(dst+".part")
	if err != nil { return "", err }
	var magic [2]byte
	_, err = io.ReadFull(probe, magic[:]); probe.Close()
	if err != nil || string(magic[:]) != "MZ" { return "", errors.New("Downloaded file is not a Windows executable") }
	if err = os.Rename(dst+".part",dst); err != nil { return "", err }
	return dst,nil
}

func installLatest(ctx context.Context) (string,error) {
	if runtime.GOOS != "windows" { return "", errors.New("In-app installation is available only on Windows") }
	s := updateCheck(ctx)
	if !s.Available { return "", errors.New(s.Message) }
	if !newer(s.Latest,version) || !versionPattern.MatchString(s.Latest) { return "", errors.New("Invalid update version") }
	cache, err := os.UserCacheDir()
	if err != nil { return "", err }
	client := &http.Client{Timeout: 85*time.Second, CheckRedirect:updateRedirect}
	base := releasesURL+"/download/v"+s.Latest
	name := "JacksCameraVault-v"+s.Latest+"-win-x64.exe"
	path, err := stageRelease(ctx, client, base, name, filepath.Join(cache,"JacksCameraVault","Updates"))
	if err != nil { return "", err }
	if err = launchUpdate(path); err != nil { return "", fmt.Errorf("Verified update saved at %s, but launch failed: %w",path,err) }
	return s.Latest,nil
}
