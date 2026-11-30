package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const version = "0.6.0"
const releaseRepo = "zackadoorie-cpu/jacks-camera-vault"
const releasesURL = "https://github.com/" + releaseRepo + "/releases"

var versionPattern = regexp.MustCompile(`^v?([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})$`)

func newer(tag, current string) bool {
	a, b := versionPattern.FindStringSubmatch(tag), versionPattern.FindStringSubmatch(current)
	if a == nil || b == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		x, _ := strconv.Atoi(a[i])
		y, _ := strconv.Atoi(b[i])
		if x != y {
			return x > y
		}
	}
	return false
}

type updateStatus struct {
	Current   string `json:"current"`
	Latest    string `json:"latest"`
	Available bool   `json:"available"`
	URL       string `json:"url"`
	Message   string `json:"message"`
}

func checkRelease(ctx context.Context, client *http.Client, endpoint string) updateStatus {
	s := updateStatus{Current: version, URL: releasesURL}
	req, e := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if e != nil {
		s.Message = "Invalid update request"
		return s
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "JacksCameraVault/"+version)
	res, e := client.Do(req)
	if e != nil {
		s.Message = "Update check failed: network unavailable"
		return s
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		s.Message = fmt.Sprintf("GitHub returned %d; repository or public release may not be available", res.StatusCode)
		return s
	}
	var rel struct {
		Tag        string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
		Assets     []struct {
			Name string `json:"name"`
		} `json:"assets"`
	}
	if e = json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&rel); e != nil || rel.Draft || rel.Prerelease || !versionPattern.MatchString(rel.Tag) {
		s.Message = "No valid stable release found"
		return s
	}
	s.Latest = strings.TrimPrefix(rel.Tag, "v")
	hasExe, hasHash := false, false
	for _, a := range rel.Assets {
		hasExe = hasExe || a.Name == "JacksCameraVault-v"+s.Latest+"-win-x64.exe"
		hasHash = hasHash || a.Name == "SHA256SUMS.txt"
	}
	if !hasExe || !hasHash {
		s.Message = "Release is missing its executable or checksum"
		return s
	}
	s.Available = newer(s.Latest, version)
	s.Message = "You are up to date"
	if s.Available {
		s.Message = "New version available; download manually from GitHub Releases and verify its checksum"
	}
	return s
}
func updateCheck(ctx context.Context) updateStatus {
	client := &http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return checkRelease(ctx, client, "https://api.github.com/repos/"+releaseRepo+"/releases/latest")
}
