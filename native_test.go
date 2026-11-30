package main

import (
	"bytes"
	"context"
	"image"
	"image/jpeg"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNativeValidate(t *testing.T) {
	c := defaultNative()
	if c.validate() != nil {
		t.Fatal(c.validate())
	}
	for _, ip := range []string{"8.8.8.8", "127.0.0.1", "localhost", "::1", "1"} {
		bad := c
		bad.IP = ip
		if bad.validate() == nil {
			t.Fatal(ip)
		}
	}
	for _, p := range []string{"http://example.com/", "//example.com/", "/test?secret=1"} {
		bad := c
		bad.Path = p
		if bad.validate() == nil {
			t.Fatal(p)
		}
	}
}
func TestNativeJPEG(t *testing.T) {
	var j bytes.Buffer
	jpeg.Encode(&j, image.NewRGBA(image.Rect(0, 0, 64, 48)), nil)
	for _, multi := range []bool{false, true} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if multi {
				w.Header().Set("Content-Type", "multipart/x-mixed-replace; boundary=cam")
				w.Write([]byte("--cam\r\nContent-Type: image/jpeg\r\n\r\n"))
				w.Write(j.Bytes())
				w.Write([]byte("\r\n--cam--\r\n"))
			} else {
				w.Header().Set("Content-Type", "image/jpeg")
				w.Write(j.Bytes())
			}
		}))
		h, p, _ := net.SplitHostPort(strings.TrimPrefix(s.URL, "http://"))
		port, _ := strconv.Atoi(p)
		d, e := fetchNative(context.Background(), nativeConfig{IP: h, Port: port, Path: "/snapshot.cgi"}, nativeClient())
		s.Close()
		if e != nil {
			t.Fatal(e)
		}
		cfg, e := png.DecodeConfig(bytes.NewReader(d))
		if e != nil || cfg.Width != 64 || cfg.Height != 48 {
			t.Fatal(cfg, e)
		}
	}
}
func TestNativeAuthAndRedirect(t *testing.T) {
	for _, code := range []int{401, 302} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "http://127.0.0.1:1/")
			w.WriteHeader(code)
		}))
		h, p, _ := net.SplitHostPort(strings.TrimPrefix(s.URL, "http://"))
		port, _ := strconv.Atoi(p)
		_, e := fetchNative(context.Background(), nativeConfig{IP: h, Port: port, Path: "/snapshot.cgi"}, nativeClient())
		s.Close()
		if e == nil {
			t.Fatal("accepted", code)
		}
	}
}

func TestNativeRecording(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var j bytes.Buffer
	jpeg.Encode(&j, image.NewRGBA(image.Rect(0, 0, 64, 48)), nil)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/jpeg")
		w.Write(j.Bytes())
	}))
	defer s.Close()
	h, p, _ := net.SplitHostPort(strings.TrimPrefix(s.URL, "http://"))
	port, _ := strconv.Atoi(p)
	b := bridge{native: &nativeConfig{IP: h, Port: port, Path: "/snapshot.cgi"}}
	if e := b.rec.start(&b, crop{0, 0, 1, 1}, time.Second); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(4 * time.Second)
	for b.rec.snapshot().Frames < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	b.rec.stop()
	st := b.rec.snapshot()
	if st.Frames < 2 || !strings.HasSuffix(st.File, ".avi") {
		t.Fatal(st)
	}
}
