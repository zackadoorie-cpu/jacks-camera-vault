package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		v    string
		want bool
	}{{"v0.7.1", true}, {"v0.7.0", false}, {"v0.6.3", false}, {"v0.6.2", false}, {"v0.6.1", false}, {"0.10.0", true}, {"0.5.0", false}, {"0.4.9", false}, {"0.6.0-beta", false}} {
		if newer(c.v, version) != c.want {
			t.Fatal(c)
		}
	}
}
func TestUpdateCheck(t *testing.T) {
	for _, c := range []struct {
		body string
		want bool
	}{{`{"tag_name":"v0.7.1","assets":[{"name":"JacksCameraVault-v0.7.1-win-x64.exe"},{"name":"SHA256SUMS.txt"}]}`, true}, {`{"tag_name":"v0.7.1","assets":[]}`, false}, {`{"tag_name":"v0.7.1","draft":true}`, false}} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(c.body)) }))
		v := checkRelease(context.Background(), s.Client(), s.URL)
		s.Close()
		if v.Available != c.want {
			t.Fatal(v)
		}
	}
}
