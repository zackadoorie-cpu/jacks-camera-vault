package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/jpeg"
	"image/png"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Native mode is a bounded local HTTP JPEG snapshot client, not a PPPP client.
// It deliberately does not guess credentials or send proprietary commands.
type nativeConfig struct {
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	Path     string `json:"path"`
	User     string `json:"user"`
	Password string `json:"password"`
	CGI      bool   `json:"cgi"`
}

func defaultNative() nativeConfig {
	return nativeConfig{IP: "192.168.137.115", Port: 81, Path: "/snapshot.cgi"}
}
func (c nativeConfig) validate() error {
	ip := net.ParseIP(c.IP)
	if ip == nil || ip.To4() == nil || !ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
		return errors.New("Enter the camera's private IPv4 address")
	}
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("Invalid TCP port")
	}
	u, e := url.ParseRequestURI(c.Path)
	if e != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(c.Path, "/") || strings.HasPrefix(c.Path, "//") || u.RawQuery != "" || u.Fragment != "" || len(c.Path) > 256 {
		return errors.New("Enter a local path such as /snapshot.cgi, without a query")
	}
	if len(c.User) > 128 || len(c.Password) > 256 || strings.ContainsAny(c.User+c.Password, "\r\n\x00") {
		return errors.New("Invalid credentials")
	}
	return nil
}
func (c nativeConfig) addr() string { return net.JoinHostPort(c.IP, strconv.Itoa(c.Port)) }
func (c nativeConfig) target() string {
	u := url.URL{Scheme: "http", Host: c.addr(), Path: c.Path}
	if c.CGI && c.User != "" {
		q := url.Values{"loginuse": {c.User}, "loginpas": {c.Password}, "user": {c.User}, "pwd": {c.Password}}
		u.RawQuery = q.Encode()
	}
	return u.String()
}
func nativeClient() *http.Client {
	return &http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext, ResponseHeaderTimeout: 3 * time.Second, DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func probeNative(ctx context.Context, c nativeConfig) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, e := (&net.Dialer{}).DialContext(ctx, "tcp4", c.addr())
	if e != nil {
		return "", fmt.Errorf("TCP %d did not accept a connection (no local service confirmed)", c.Port)
	}
	conn.Close()
	return fmt.Sprintf("TCP %d accepted a connection; try Start live view to test the JPEG endpoint", c.Port), nil
}

const maxJPEG = 8 << 20

func fetchNative(ctx context.Context, c nativeConfig, client *http.Client) ([]byte, error) {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, c.target(), nil)
	if e != nil {
		return nil, errors.New("Invalid camera request")
	}
	req.Header.Set("Accept", "image/jpeg, multipart/x-mixed-replace")
	if !c.CGI && c.User != "" {
		req.SetBasicAuth(c.User, c.Password)
	}
	res, e := client.Do(req)
	if e != nil {
		return nil, errors.New("Direct camera request failed; check IP, port and local service")
	}
	defer res.Body.Close()
	if res.StatusCode == 401 || res.StatusCode == 403 {
		return nil, errors.New("Authentication required or rejected; check your camera credentials")
	}
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("Camera returned HTTP %d", res.StatusCode)
	}
	media, p, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if e != nil {
		return nil, errors.New("Camera did not return a recognised JPEG content type")
	}
	var reader io.Reader = res.Body
	if strings.HasPrefix(media, "multipart/") {
		if p["boundary"] == "" {
			return nil, errors.New("Missing MJPEG boundary")
		}
		part, e := multipart.NewReader(io.LimitReader(res.Body, maxJPEG+65536), p["boundary"]).NextPart()
		if e != nil {
			return nil, errors.New("No MJPEG frame received")
		}
		reader = part
	} else if media != "image/jpeg" && media != "image/jpg" && media != "application/octet-stream" {
		return nil, errors.New("Camera did not return JPEG video")
	}
	data, e := io.ReadAll(io.LimitReader(reader, maxJPEG+1))
	if e != nil || len(data) > maxJPEG {
		return nil, errors.New("JPEG frame exceeded limit or timed out")
	}
	cfg, e := jpeg.DecodeConfig(bytes.NewReader(data))
	if e != nil || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 4096 || cfg.Height > 4096 {
		return nil, errors.New("Camera did not return a supported JPEG frame")
	}
	img, e := jpeg.Decode(bytes.NewReader(data))
	if e != nil {
		return nil, errors.New("Invalid JPEG frame")
	}
	var out bytes.Buffer
	if e = png.Encode(&out, img); e != nil {
		return nil, e
	}
	if out.Len() > maxPNG {
		return nil, errors.New("Decoded frame too large")
	}
	return out.Bytes(), nil
}
