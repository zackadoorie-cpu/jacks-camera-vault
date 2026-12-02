package main

import (
	"bytes"
	"context"
	"image"
	"image/png"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestForeground(t *testing.T) {
	for _, s := range []string{"mCurrentFocus=Window{9 u0 com.langxing.zhilianjiumu/.Main}", "topResumedActivity=ActivityRecord{1 com.langxing.zhilianjiumu/.Main}"} {
		if !foreground(s) {
			t.Fatal(s)
		}
	}
	if foreground("background com.langxing.zhilianjiumu/.Main") {
		t.Fatal("background accepted")
	}
}
func TestFrame(t *testing.T) {
	var buf bytes.Buffer
	png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 16, 16)))
	b := bridge{run: func(_ context.Context, a ...string) ([]byte, error) {
		if strings.Contains(strings.Join(a, " "), "screencap") {
			return buf.Bytes(), nil
		}
		return []byte("mCurrentFocus=com.langxing.zhilianjiumu/.Main"), nil
	}}
	if d, e := b.frame(context.Background()); e != nil || !bytes.Equal(d, buf.Bytes()) {
		t.Fatal(e)
	}
	b.run = func(_ context.Context, a ...string) ([]byte, error) {
		return []byte("mCurrentFocus=other.app/.Main"), nil
	}
	if _, e := b.frame(context.Background()); e == nil {
		t.Fatal("other app allowed")
	}
}
func TestRoute(t *testing.T) {
	b := bridge{host: "127.0.0.1:1234", token: "secret"}
	for _, tt := range []struct {
		url  string
		want int
	}{{"http://127.0.0.1:1234/secret/", 200}, {"http://127.0.0.1:1234/secret/status", 200}, {"http://127.0.0.1:1234/secret/frame", 403}, {"http://127.0.0.1:1234/wrong/", 404}, {"http://evil.example/secret/", 403}} {
		r := httptest.NewRequest("GET", tt.url, nil)
		w := httptest.NewRecorder()
		b.handler(w, r)
		if w.Code != tt.want {
			t.Errorf("%s got %d want %d", tt.url, w.Code, tt.want)
		}
	}
}

func TestProtocolEvidenceEndpointPrivate(t *testing.T) {
	b := bridge{host:"127.0.0.1:1234",token:"secret",packet:&packetLive{evidence:newProtocolEvidence()}}
	url:="http://127.0.0.1:1234/secret/protocol/evidence"
	w:=httptest.NewRecorder()
	b.handler(w,httptest.NewRequest("GET",url,nil))
	if w.Code!=403 {t.Fatalf("Unauthenticated protocol report: %d",w.Code)}
	req:=httptest.NewRequest("GET",url,nil)
	req.Header.Set("X-Camera-Vault","capture")
	w=httptest.NewRecorder()
	b.handler(w,req)
	if w.Code!=200||!strings.Contains(w.Body.String(),`"sdkRoute":"unresolved"`)||strings.Contains(w.Body.String(),"192.168.137.115"){t.Fatalf("Protocol report exposed or misclassified: %d %s",w.Code,w.Body.String())}
}

func TestAPKInspectEndpointGuard(t *testing.T) {
 b:=bridge{host:"127.0.0.1:1234",token:"secret"}
 url:="http://127.0.0.1:1234/secret/apk/inspect"
 req:=httptest.NewRequest("POST",url,nil)
 w:=httptest.NewRecorder()
 b.handler(w,req)
 if w.Code!=403{t.Fatalf("Missing header must fail: %d",w.Code)}
 req=httptest.NewRequest("POST",url,nil)
 req.Header.Set("X-Camera-Vault","capture")
 w=httptest.NewRecorder()
 b.handler(w,req)
 if w.Code!=409{t.Fatalf("Disabled mode must fail: %d",w.Code)}
}

func TestVueRouteTraceRequiresExplicitOwnership(t *testing.T){
 b:=bridge{host:"127.0.0.1:1234",token:"secret",adb:"not-real"}
 u:="http://127.0.0.1:1234/secret/route/trace"
 for _,tc:=range []struct{body string;header string;want int}{
  {`{"authorized":true}`,"",403},
  {`{"authorized":false}`,"capture",400},
  {`{}`,"capture",400},
 }{
  req:=httptest.NewRequest("POST",u,strings.NewReader(tc.body))
  if tc.header!=""{req.Header.Set("X-Camera-Vault",tc.header)}
  w:=httptest.NewRecorder()
  b.handler(w,req)
  if w.Code!=tc.want{t.Fatalf("got %d want %d: %s",w.Code,tc.want,w.Body.String())}
 }
}
