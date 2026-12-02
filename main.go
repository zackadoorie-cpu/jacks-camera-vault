package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed index.html
var assets embed.FS

const serial = "emulator-5554"
const pkg = "com.langxing.zhilianjiumu"
const maxPNG = 32 << 20

type bridge struct {
	adb         string
	native      *nativeConfig
	packet      *packetLive
	xqp         *xqpSource
	rec         recorder
	mu          sync.Mutex
	updateMu    sync.Mutex
	shutdown    chan struct{}
	host, token string
	run         func(context.Context, ...string) ([]byte, error)
}

func findADB() string {
	if p := os.Getenv("CAMERA_VAULT_ADB"); p != "" {
		if s, e := os.Stat(p); e == nil && !s.IsDir() {
			return p
		}
	}
	candidates := []string{`C:\LDPlayer\LDPlayer14\adb.exe`, `C:\LDPlayer\LDPlayer9\adb.exe`, `C:\LDPlayer\LDPlayer4\adb.exe`}
	for _, p := range candidates {
		if s, e := os.Stat(p); e == nil && !s.IsDir() {
			return p
		}
	}
	if p, e := exec.LookPath("adb.exe"); e == nil {
		return p
	}
	return ""
}
func (b *bridge) command(ctx context.Context, args ...string) ([]byte, error) {
	if b.run != nil {
		return b.run(ctx, args...)
	}
	if b.adb == "" {
		return nil, errors.New("LDPlayer ADB not found. Expected C:\\LDPlayer\\LDPlayer14\\adb.exe")
	}
	cmd := exec.CommandContext(ctx, b.adb, args...)
	hide(cmd)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, e := cmd.Output()
	if e != nil {
		if ctx.Err() != nil {
			return nil, errors.New("ADB timed out; check LDPlayer is running")
		}
		return nil, fmt.Errorf("ADB failed: %s", strings.TrimSpace(stderr.String()))
	}
	return out, nil
}
func foreground(s string) bool {
	// Prefer the actual focused window over an underlying resumed activity.
	for _, marker := range []string{"mCurrentFocus=", "topResumedActivity=", "mResumedActivity:", "mFocusedApp="} {
		for _, line := range strings.Split(s, "\n") {
			if strings.Contains(line, marker) {
				return strings.Contains(line, pkg+"/")
			}
		}
	}
	return false
}
func (b *bridge) focus(ctx context.Context) error {
	out, e := b.command(ctx, "-s", serial, "shell", "dumpsys", "window", "windows")
	if e == nil && foreground(string(out)) {
		return nil
	}
	if e == nil && strings.Contains(string(out), "mCurrentFocus=Window{") {
		return errors.New("Open Vue990 in LDPlayer, then resume")
	}
	out, e = b.command(ctx, "-s", serial, "shell", "dumpsys", "activity", "activities")
	if e != nil {
		return e
	}
	if !foreground(string(out)) {
		return errors.New("Open Vue990 and its live camera view in LDPlayer, then resume")
	}
	return nil
}
func (b *bridge) frame(ctx context.Context) ([]byte, error) {
	if !b.mu.TryLock() {
		return nil, errors.New("A capture is already running")
	}
	defer b.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if b.xqp!=nil{return b.xqp.frame()}
	if b.packet != nil { return b.packet.frame() }
	if b.native != nil {
		return fetchNative(ctx, *b.native, nativeClient())
	}
	if e := b.focus(ctx); e != nil {
		return nil, e
	}
	data, e := b.command(ctx, "-s", serial, "exec-out", "screencap", "-p")
	if e != nil {
		return nil, e
	}
	if len(data) > maxPNG {
		return nil, errors.New("Screen capture too large")
	}
	cfg, e := png.DecodeConfig(bytes.NewReader(data))
	if e != nil || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 4096 || cfg.Height > 4096 {
		return nil, errors.New("ADB did not return a valid supported PNG")
	}
	// Recheck foreground before releasing the image, to reduce accidental display of other apps.
	if e := b.focus(ctx); e != nil {
		return nil, e
	}
	return data, nil
}
func (b *bridge) handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src blob: data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
	if r.Host != b.host || (r.Method != "GET" && r.Method != "POST") {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	root := "/" + b.token + "/"
	if r.Method == "POST" {
		if r.Header.Get("X-Camera-Vault") != "capture" {
			http.Error(w, "Forbidden", 403)
			return
		}
		switch r.URL.Path {
		case root + "xqp/start", root + "xqp/stop":
			if b.xqp==nil{http.Error(w,"Not in native XQP2P mode",409);return}
			if !b.updateMu.TryLock(){http.Error(w,"Recording or update operation is in progress",409);return}
			defer b.updateMu.Unlock()
			b.rec.mu.Lock()
			defer b.rec.mu.Unlock()
			if b.rec.status.Active{http.Error(w,"Stop and save recording before changing source",409);return}
			if r.URL.Path==root+"xqp/start" {
				var cfg xqpConfig
				if err:=json.NewDecoder(http.MaxBytesReader(w,r.Body,4096)).Decode(&cfg);err!=nil{http.Error(w,"Invalid camera settings",400);return}
				if err:=b.xqp.start(cfg);err!=nil{http.Error(w,err.Error(),400);return}
			}else{b.xqp.stop()}
			w.Header().Set("Content-Type","application/json")
			json.NewEncoder(w).Encode(map[string]string{"status":b.xqp.status()})
			return
		case root + "route/trace":
            if b.adb=="" || b.native!=nil || b.packet!=nil || b.xqp!=nil {
                http.Error(w,"Vue990 runtime trace requires LDPlayer bridge mode",409)
                return
            }
            var request struct {Authorized bool `json:"authorized"`}
            if err:=json.NewDecoder(http.MaxBytesReader(w,r.Body,512)).Decode(&request);err!=nil||!request.Authorized {
                http.Error(w,"Confirm that you own and are authorized to inspect this Vue990 camera",400)
                return
            }
            if !b.updateMu.TryLock(){
                http.Error(w,"Another inspection or update operation is in progress",409)
                return
            }
            defer b.updateMu.Unlock()
            if b.rec.snapshot().Active {
                http.Error(w,"Stop recording before starting a native SDK trace",409)
                return
            }
            result,err:=b.traceVueRoute(r.Context())
            if err!=nil{http.Error(w,err.Error(),503);return}
            w.Header().Set("Content-Type","application/json")
            json.NewEncoder(w).Encode(result)
            return
        case root + "apk/inspect":
            if b.adb=="" || b.native!=nil || b.packet!=nil || b.xqp!=nil {
                http.Error(w,"Vue990 APK inspection requires the LDPlayer bridge source",409)
                return
            }
            if !b.updateMu.TryLock() {
                http.Error(w,"Another Camera Vault operation is active (possibly a native trace). Start APK inspection only after that operation completes.",409)
                return
            }
            defer b.updateMu.Unlock()
            if b.rec.snapshot().Active {
                http.Error(w,"Stop and save recording before inspecting Vue990",409)
                return
            }
            result,err:=inspectInstalledVue990(r.Context(),b.adb)
            if err!=nil{http.Error(w,err.Error(),503);return}
            w.Header().Set("Content-Type","application/json")
            json.NewEncoder(w).Encode(result)
            return
        case root + "native/config":
			if b.native == nil {
				http.Error(w, "Not in direct mode", 409)
				return
			}
			var c nativeConfig
			if e := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&c); e != nil {
				http.Error(w, "Invalid camera settings", 400)
				return
			}
			if e := c.validate(); e != nil {
				http.Error(w, e.Error(), 400)
				return
			}
			b.rec.mu.Lock()
			defer b.rec.mu.Unlock()
			if b.rec.status.Active {
				http.Error(w, "Stop recording before changing camera settings", 409)
				return
			}
			b.mu.Lock()
			*b.native = c
			b.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"ok":true}`))
			return
		case root + "update/install":
			if !b.updateMu.TryLock() {
				http.Error(w, "Another recording or update operation is running", 409)
				return
			}
			defer b.updateMu.Unlock()
			if b.rec.snapshot().Active {
				http.Error(w, "Stop and save recording before installing an update", 409)
				return
			}
			if b.shutdown == nil {
				http.Error(w, "Updater unavailable", 503)
				return
			}
			select {
			case <-b.shutdown:
				http.Error(w, "Update already launched", 409)
				return
			default:
			}
			ctx, cancel := context.WithTimeout(r.Context(), 100*time.Second)
			defer cancel()
			tag, e := installLatest(ctx)
			if e != nil {
				http.Error(w, e.Error(), 502)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{"message": "Verified v"+tag+" launched. Close this old dashboard."})
			if fl, ok := w.(http.Flusher); ok { fl.Flush() }
			close(b.shutdown)
			return
		case root + "record/start":
			if !b.updateMu.TryLock() {
				http.Error(w, "An update is running; recording not started", 409)
				return
			}
			defer b.updateMu.Unlock()
			if b.shutdown != nil {
				select {
				case <-b.shutdown:
					http.Error(w, "Update already launched", 409)
					return
				default:
				}
			}
			var req struct {
				Crop     crop
				Interval int
			}
			if e := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&req); e != nil {
				http.Error(w, "Invalid recording settings", 400)
				return
			}
			if e := b.rec.start(b, req.Crop, time.Duration(req.Interval)*time.Millisecond); e != nil {
				http.Error(w, e.Error(), 409)
				return
			}
		case root + "record/stop":
			b.rec.stop()
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(b.rec.snapshot())
		return
	}
	switch r.URL.Path {
	case root:
		data, _ := assets.ReadFile("index.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(data)
	case root + "status":
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"adbFound": b.adb != "", "serial": serial, "direct": b.native != nil, "packet": b.packet != nil, "xqp":b.xqp!=nil})
	case root + "native/probe":
		if b.native == nil || r.Header.Get("X-Camera-Vault") != "capture" {
			http.Error(w, "Forbidden", 403)
			return
		}
		b.mu.Lock()
		c := *b.native
		b.mu.Unlock()
		msg, e := probeNative(r.Context(), c)
		if e != nil {
			http.Error(w, e.Error(), 503)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte(msg))
	case root + "updates":
		if r.Header.Get("X-Camera-Vault") != "capture" {
			http.Error(w, "Forbidden", 403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(updateCheck(r.Context()))
	case root + "record/status":
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(b.rec.snapshot())
	case root + "protocol/evidence":
		if b.packet==nil || r.Header.Get("X-Camera-Vault")!="capture" {
			http.Error(w,"Forbidden",http.StatusForbidden)
			return
		}
		report:=b.packet.evidence.snapshot()
		b.packet.mu.Lock()
		report.OriginalVideoActive=len(b.packet.latest)>0&&time.Since(b.packet.last)<3*time.Second
		b.packet.mu.Unlock()
		w.Header().Set("Content-Type","application/json")
		json.NewEncoder(w).Encode(report)
	case root + "frame":
		if r.Header.Get("X-Camera-Vault") != "capture" {
			http.Error(w, "Forbidden", 403)
			return
		}
		data, recording := b.rec.cached()
		var e error
		if recording {
			if len(data) == 0 {
				http.Error(w, "Waiting for recording frame", 503)
				return
			}
		} else {
			data, e = b.frame(r.Context())
		}
		if e != nil {
			http.Error(w, e.Error(), 503)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Write(data)
	default:
		http.NotFound(w, r)
	}
}
func main() {
	input := bufio.NewReader(os.Stdin)
	fmt.Println("Jack's Camera Vault v" + version)
	fmt.Println("1. Direct local camera test (no LDPlayer; experimental)")
	fmt.Println("2. LDPlayer bridge (recommended for X5)")
	fmt.Println("3. Original frames and automatic protocol evidence from an authorized session (Npcap; no capture file)")
	fmt.Println("4. Legacy iLnk LAN experiment (this X5 has not replied; no cloud connection)")
	fmt.Print("Choose [2]: ")
	choice, _ := input.ReadString('\n')
	choice = strings.TrimSpace(choice)
	if choice != "" && choice != "1" && choice != "2" && choice != "3" && choice != "4" {
		fmt.Println("Invalid option. Restart and choose 1, 2, 3 or 4.")
		return
	}
	var key [24]byte
	if _, e := io.ReadFull(rand.Reader, key[:]); e != nil {
		log.Fatal(e)
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		log.Fatal(e)
	}
	b := &bridge{adb: findADB(), host: l.Addr().String(), token: hex.EncodeToString(key[:]), shutdown: make(chan struct{})}
	if choice=="4"{b.xqp=&xqpSource{};defer b.xqp.stop()}
	if choice == "1" {
		c := defaultNative()
		b.native = &c
	}
	if choice == "3" {
		fmt.Print("Your own camera IPv4 address [192.168.137.115]: ")
		ipText, _ := input.ReadString('\n')
		ipText = strings.TrimSpace(ipText)
		if ipText == "" { ipText = "192.168.137.115" }
		ip, err := netip.ParseAddr(ipText)
		if err != nil || !ip.Is4() || !ip.IsPrivate() { fmt.Println("Invalid private camera IP."); return }
		fmt.Printf("Capture only your authorized camera's active stream from %s? Type YES: ",ip)
		agree,_:=input.ReadString('\n')
		if strings.TrimSpace(agree)!="YES" {return}
		s,err:=openPacketLive(ip)
		if err!=nil {fmt.Println(err);fmt.Println("Press Enter to exit.");input.ReadString('\n');return}
		b.packet=s
		defer s.close()
	}
	url := "http://" + b.host + "/" + b.token + "/"
	srv := &http.Server{Handler: http.HandlerFunc(b.handler), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 110 * time.Second, IdleTimeout: 20 * time.Second}
	if b.xqp!=nil {fmt.Println("Legacy iLnk LAN test only: the physical X5 has not answered its discovery request. Use option 3 for original-frame capture with a Vue990 session.")} else if b.packet != nil {
		fmt.Println("Original-frame mode: open Vue990 live view on a device using this PC's hotspot. No screen capture. Active vendor session still required.")
	} else if b.native != nil {
		fmt.Println("Direct local JPEG mode: LDPlayer and Vue990 not used. X5 compatibility unverified.")
	} else {
		fmt.Println("Bridge mode: requires Vue990 open in LDPlayer.")
		if b.adb != "" {
			fmt.Println("ADB:", filepath.Clean(b.adb))
		} else {
			fmt.Println("ADB not found; check LDPlayer installation.")
		}
	}
	fmt.Println("Dashboard:", url)
	fmt.Println("Keep this window open. Press Enter here to stop the dashboard.")
	go func() {
		if e := srv.Serve(l); e != nil && !errors.Is(e, http.ErrServerClosed) {
			log.Print(e)
		}
	}()
	if e := openDashboard(url); e != nil {
		fmt.Println("Open the dashboard URL in your browser:", e)
	}
	quit := make(chan struct{})
	go func() { input.ReadString('\n'); close(quit) }()
	select {
	case <-quit:
	case <-b.shutdown:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
	b.rec.stop()
}
