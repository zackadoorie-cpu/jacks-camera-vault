package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/draw"
	"image/jpeg"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type crop struct{ X, Y, W, H float64 }

func (c crop) valid() bool {
	return !math.IsNaN(c.X+c.Y+c.W+c.H) && c.X >= 0 && c.Y >= 0 && c.W >= .02 && c.H >= .02 && c.X+c.W <= 1.000001 && c.Y+c.H <= 1.000001
}
func (c crop) rect(w, h int) image.Rectangle {
	x := int(c.X * float64(w))
	y := int(c.Y * float64(h))
	cw := int(c.W * float64(w))
	ch := int(c.H * float64(h))
	return image.Rect(x, y, x+cw, y+ch).Intersect(image.Rect(0, 0, w, h))
}

type recordStatus struct {
	Active  bool   `json:"active"`
	Frames  int    `json:"frames"`
	File    string `json:"file"`
	Message string `json:"message"`
	Seconds int    `json:"seconds"`
	Clips   int    `json:"clips"`
	Bytes   int64  `json:"bytes"`
}
type recorder struct {
	mu              sync.Mutex
	status          recordStatus
	latest          []byte
	cancel          context.CancelFunc
	done            chan struct{}
	started         time.Time
	segmentDuration time.Duration // test override
	segmentBytes    int64         // test override
}

func (r *recorder) snapshot() recordStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.status
	if s.Active {
		s.Seconds = int(time.Since(r.started).Seconds())
	}
	return s
}
func (r *recorder) cached() ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.latest, r.status.Active
}
func (r *recorder) stop() {
	r.mu.Lock()
	cancel, done := r.cancel, r.done
	r.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}
func (r *recorder) start(b *bridge, c crop, interval time.Duration) error {
	if !c.valid() {
		return errors.New("Invalid crop")
	}
	if b.native != nil && interval < time.Second {
		return errors.New("Direct snapshot mode requires 1 second interval")
	}
	if interval < 250*time.Millisecond || interval > time.Second {
		return errors.New("Invalid recording refresh")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.status.Active {
		return errors.New("Recording already running")
	}
	if b.native == nil && b.packet == nil && b.vendor==nil && b.adb == "" && b.run == nil {
		return errors.New("ADB not found")
	}
	home, e := os.UserHomeDir()
	if e != nil {
		return e
	}
	dir := filepath.Join(home, "Videos", "Camera Vault")
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.done = make(chan struct{})
	r.started = time.Now()
	r.latest = nil
	r.status = recordStatus{Active: true, Message: "Starting recording…"}
	go r.loop(ctx, b, c, interval, dir, r.done)
	return nil
}

// Include incomplete clips in the budget. Never delete footage automatically.
const storageCap int64 = 10 << 30

func recordingBytes(dir string) (int64, error) {
	entries, e := os.ReadDir(dir)
	if e != nil {
		return 0, e
	}
	var total int64
	for _, v := range entries {
		if !strings.HasPrefix(v.Name(), "CameraVault-") || !(strings.HasSuffix(v.Name(), ".avi") || strings.HasSuffix(v.Name(), ".avi.part")) || v.Type()&os.ModeSymlink != 0 {
			continue
		}
		i, e := v.Info()
		if e != nil {
			return 0, e
		}
		if i.Mode().IsRegular() {
			total += i.Size()
		}
	}
	return total, nil
}
func (r *recorder) loop(ctx context.Context, b *bridge, c crop, interval time.Duration, dir string, done chan struct{}) {
	var f *os.File
	var a *aviWriter
	var first, last time.Time
	var issue error
	var count, total, clips int
	var saved string
	var sourceW, sourceH int
	duration := r.segmentDuration
	if duration == 0 {
		duration = 10 * time.Minute
	}
	limit := r.segmentBytes
	if limit == 0 {
		limit = 512 << 20
	}
	finalize := func() error {
		if f == nil {
			return nil
		}
		name := f.Name()
		var e error
		if a != nil && count > 0 {
			e = a.finish(last.Sub(first))
		}
		if ce := f.Close(); e == nil {
			e = ce
		}
		if count == 0 {
			os.Remove(name)
		} else if e == nil {
			target := strings.TrimSuffix(name, ".part")
			if e = os.Rename(name, target); e == nil {
				saved = target
				clips++
			}
		}
		f = nil
		a = nil
		count = 0
		return e
	}
	defer func() {
		if e := finalize(); e != nil {
			issue = fmt.Errorf("Finalize failed: %w", e)
		}
		used, _ := recordingBytes(dir)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.status.Active = false
		r.status.File = saved
		r.status.Clips = clips
		r.status.Bytes = used
		r.status.Seconds = int(time.Since(r.started).Seconds())
		r.status.Message = "Recording saved"
		if issue != nil {
			r.status.Message = issue.Error()
		} else if total == 0 {
			r.status.Message = "No frames recorded"
		}
		r.latest = nil
		r.cancel = nil
		close(done)
	}()
	for ctx.Err() == nil {
		t := time.Now()
		data, e := b.frame(ctx)
		if e != nil {
			if ctx.Err() != nil {
				return
			}
			if e.Error() == "A capture is already running" {
				select {
				case <-ctx.Done():
					return
				case <-time.After(150 * time.Millisecond):
					continue
				}
			}
			issue = fmt.Errorf("Recording stopped: %w", e)
			return
		}
		img, e := png.Decode(bytes.NewReader(data))
		if e != nil {
			issue = e
			return
		}
		w, h := img.Bounds().Dx(), img.Bounds().Dy()
		rect := c.rect(w, h)
		if rect.Empty() {
			issue = errors.New("Crop is empty")
			return
		}
		if a != nil && (w != sourceW || h != sourceH) {
			issue = errors.New("Recording stopped: source image size changed")
			return
		}
		cropped := image.NewRGBA(image.Rect(0, 0, rect.Dx(), rect.Dy()))
		draw.Draw(cropped, cropped.Bounds(), img, rect.Min, draw.Src)
		var j bytes.Buffer
		if e = jpeg.Encode(&j, cropped, &jpeg.Options{Quality: 85}); e != nil {
			issue = e
			return
		}
		if a != nil && (time.Since(first) >= duration || a.pos()+int64(j.Len())+int64(len(a.idx)+1)*16+32 > limit) {
			if e = finalize(); e != nil {
				issue = e
				return
			}
		}
		used, e := recordingBytes(dir)
		if e != nil {
			issue = e
			return
		}
		need := int64(j.Len()) + 1024
		if a != nil {
			need += int64(len(a.idx)+1) * 16
		}
		if used+need > storageCap {
			issue = errors.New("10 GiB storage limit reached; recording stopped. Existing clips preserved.")
			return
		}
		if a == nil {
			f, e = os.CreateTemp(dir, "CameraVault-"+time.Now().Format("20060102-150405")+"-*.avi.part")
			if e != nil {
				issue = e
				return
			}
			sourceW, sourceH = w, h
			a, e = newAVI(f, rect.Dx(), rect.Dy())
			if e != nil {
				issue = e
				return
			}
		}
		if e = a.add(j.Bytes()); e != nil {
			issue = e
			return
		}
		now := time.Now()
		if count == 0 {
			first = now
		}
		last = now
		count++
		total++
		r.mu.Lock()
		r.latest = data
		r.status.Frames = total
		r.status.Clips = clips
		r.status.File = saved
		r.status.Bytes = used + int64(j.Len())
		r.status.Message = "Recording continuously"
		r.mu.Unlock()
		delay := interval - time.Since(t)
		if delay < 0 {
			delay = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}
