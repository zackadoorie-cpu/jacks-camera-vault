package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestStageRelease(t *testing.T) {
	const name = "JacksCameraVault-v0.6.2-win-x64.exe"
	data := []byte("MZ mock executable")
	for _, test := range []struct{label, manifest string; valid bool}{
		{"verified",fmt.Sprintf("%x  %s\n",sha256.Sum256(data),name),true},
		{"wrong hash",fmt.Sprintf("%064d  %s\n",0,name),false},
		{"wrong filename",fmt.Sprintf("%x  other.exe\n",sha256.Sum256(data)),false},
		{"duplicate",fmt.Sprintf("%x  %s\n%x  %s\n",sha256.Sum256(data),name,sha256.Sum256(data),name),false},
	} {
		t.Run(test.label,func(t *testing.T){
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
				switch r.URL.Path {
				case "/SHA256SUMS.txt": fmt.Fprint(w,test.manifest)
				case "/"+name: w.Write(data)
				default: http.NotFound(w,r)
				}
			}))
			defer srv.Close()
			root := t.TempDir()
			path,err := stageRelease(context.Background(),srv.Client(),srv.URL,name,root)
			if (err==nil)!=test.valid { t.Fatalf("valid=%v path=%s err=%v",test.valid,path,err) }
			if test.valid {
				b,e:=os.ReadFile(path); if e!=nil || string(b)!=string(data) { t.Fatalf("bad staged executable: %v",e) }
			} else {
				entries,e:=os.ReadDir(root); if e!=nil || len(entries)!=0 { t.Fatalf("failed download left files: %v %v",entries,e) }
			}
		})
	}
}

func TestUpdateRedirect(t *testing.T) {
	for _,tc:=range []struct{url string;ok bool}{
		{"https://release-assets.githubusercontent.com/test",true},
		{"https://github.com/test",true},
		{"http://github.com/test",false},
		{"https://github.com.evil.test/test",false},
		{"https://github.com:443/test",false},
		{"https://user@github.com/test",false},
	}{
		req,e:=http.NewRequest("GET",tc.url,nil);if e!=nil{t.Fatal(e)}
		if (updateRedirect(req,nil)==nil)!=tc.ok {t.Fatal(tc.url)}
	}
}
