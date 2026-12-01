package main

import (
	"bytes"
	"context"
	"image"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAVI(t *testing.T) {
	p := filepath.Join(t.TempDir(), "test.avi")
	f, e := os.Create(p)
	if e != nil {
		t.Fatal(e)
	}
	a, e := newAVI(f, 32, 24)
	if e != nil {
		t.Fatal(e)
	}
	var b bytes.Buffer
	jpeg.Encode(&b, image.NewRGBA(image.Rect(0, 0, 32, 24)), nil)
	for i := 0; i < 4; i++ {
		if e = a.add(b.Bytes()); e != nil {
			t.Fatal(e)
		}
	}
	if e = a.finish(1500 * time.Millisecond); e != nil {
		t.Fatal(e)
	}
	f.Close()
	if out := os.Getenv("AVI_TEST_OUTPUT"); out != "" {
		d, _ := os.ReadFile(p)
		if e = os.WriteFile(out, d, 0600); e != nil {
			t.Fatal(e)
		}
	}
}
func TestRecorder(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	var p bytes.Buffer
	png.Encode(&p, image.NewRGBA(image.Rect(0, 0, 64, 48)))
	b := bridge{run: func(_ context.Context, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "screencap") {
			return p.Bytes(), nil
		}
		return []byte("mCurrentFocus=com.langxing.zhilianjiumu/.Main"), nil
	}}
	if e := b.rec.start(&b, crop{.1, .1, .5, .5}, 250*time.Millisecond); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(3 * time.Second)
	for b.rec.snapshot().Frames < 2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	b.rec.stop()
	s := b.rec.snapshot()
	if s.Active || s.Frames < 2 || !strings.HasSuffix(s.File, ".avi") {
		t.Fatal(s)
	}
	if _, e := os.Stat(s.File); e != nil {
		t.Fatal(e)
	}
}

func TestRotation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	var p bytes.Buffer
	png.Encode(&p, image.NewRGBA(image.Rect(0, 0, 64, 48)))
	b := bridge{run: func(_ context.Context, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "screencap") {
			return p.Bytes(), nil
		}
		return []byte("mCurrentFocus=com.langxing.zhilianjiumu/.Main"), nil
	}}
	b.rec.segmentDuration = 100 * time.Millisecond
	if e := b.rec.start(&b, crop{0, 0, 1, 1}, 250*time.Millisecond); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(4 * time.Second)
	for b.rec.snapshot().Clips < 2 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	b.rec.stop()
	s := b.rec.snapshot()
	if s.Clips < 3 || s.Active {
		t.Fatal(s)
	}
	files, _ := filepath.Glob(filepath.Join(os.Getenv("HOME"), "Videos", "Camera Vault", "*.avi"))
	if len(files) != s.Clips {
		t.Fatal(files, s)
	}
	parts, _ := filepath.Glob(filepath.Join(os.Getenv("HOME"), "Videos", "Camera Vault", "*.part"))
	if len(parts) > 0 {
		t.Fatal(parts)
	}
}
func TestStorageBudget(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(os.Getenv("HOME"), "Videos", "Camera Vault")
	os.MkdirAll(dir, 0700)
	p := filepath.Join(dir, "CameraVault-existing.avi")
	f, e := os.Create(p)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Truncate(storageCap); e != nil {
		t.Fatal(e)
	}
	f.Close()
	var buf bytes.Buffer
	png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 64, 48)))
	b := bridge{run: func(_ context.Context, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "screencap") {
			return buf.Bytes(), nil
		}
		return []byte("mCurrentFocus=com.langxing.zhilianjiumu/.Main"), nil
	}}
	if e = b.rec.start(&b, crop{0, 0, 1, 1}, 250*time.Millisecond); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(3 * time.Second)
	for b.rec.snapshot().Active && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	b.rec.stop()
	s := b.rec.snapshot()
	if s.Frames != 0 || !strings.Contains(s.Message, "storage limit") {
		t.Fatal(s)
	}
	if _, e = os.Stat(p); e != nil {
		t.Fatal(e)
	}
}
