package main

import(
 "bytes"
 "context"
 "errors"
 "net/netip"
 "sync/atomic"
 "testing"
 "time"
)
type fakeSession struct{ frames chan []byte; closed chan struct{}; closes atomic.Int32 }
func(s *fakeSession) NextJPEG(ctx context.Context)([]byte,error){select{case b:=<-s.frames:if b==nil{return nil,errors.New("offline")};return b,nil;case <-s.closed:return nil,errors.New("closed");case <-ctx.Done():return nil,ctx.Err()}}
func(s *fakeSession) Close()error{if s.closes.Add(1)==1{close(s.closed)};return nil}
type fakeIndependentBackend struct{ connect func(context.Context,cameraIdentity,cameraLocation)(independentSession,error) }
func(b fakeIndependentBackend)Connect(c context.Context,i cameraIdentity,l cameraLocation)(independentSession,error){return b.connect(c,i,l)}
func waitForSession(t *testing.T, f func()bool){t.Helper();until:=time.After(3*time.Second);ticker:=time.NewTicker(time.Millisecond);defer ticker.Stop();for !f(){select{case <-until:t.Fatal("session state timeout");case <-ticker.C:}}}
func TestIndependentReconnect(t *testing.T){
 id:=cameraIdentity{"Test","02:00:00:00:00:11"};j:=sampleJPEG(t)
 a:=&fakeSession{frames:make(chan []byte,2),closed:make(chan struct{})}
 b:=&fakeSession{frames:make(chan []byte,2),closed:make(chan struct{})}
 var attempts atomic.Int32
 locate:=func(context.Context,cameraIdentity)(cameraLocation,error){ip:="192.168.137.100";if attempts.Load()>0{ip="192.168.137.101"};return cameraLocation{Name:id.Name,MAC:id.MAC,IP:netip.MustParseAddr(ip)},nil}
 backend:=fakeIndependentBackend{func(_ context.Context,_ cameraIdentity,l cameraLocation)(independentSession,error){if attempts.Add(1)==1{if l.IP.String()!="192.168.137.100"{t.Error(l.IP)};return a,nil};if l.IP.String()!="192.168.137.101"{t.Error(l.IP)};return b,nil}}
 r,e:=startCameraSession(context.Background(),id,locate,backend,5*time.Millisecond);if e!=nil{t.Fatal(e)};defer r.stop()
 a.frames<-j
 waitForSession(t,func()bool{return r.snapshot().Frames==1})
 got,e:=r.latestJPEG();if e!=nil||!bytes.Equal(got,j){t.Fatal(e)}
 got[0]=0
 again,e:=r.latestJPEG();if e!=nil||!bytes.Equal(again,j){t.Fatal("caller mutated frame")}
 a.frames<-nil
 waitForSession(t,func()bool{return attempts.Load()>=2 && r.snapshot().Status=="waiting for frame"})
 if _,e=r.latestJPEG();e==nil{t.Fatal("stale frame after disconnect")}
 b.frames<-j
 waitForSession(t,func()bool{return r.snapshot().Frames==2})
 r.stop()
 if a.closes.Load()!=1||b.closes.Load()!=1||r.snapshot().Status!="stopped"{t.Fatal("session leak")}
}
func TestIndependentRejectWrongIdentity(t *testing.T){
 id:=cameraIdentity{"Test","02:00:00:00:00:11"};var calls atomic.Int32
 locate:=func(context.Context,cameraIdentity)(cameraLocation,error){return cameraLocation{MAC:"02:00:00:00:00:12",IP:netip.MustParseAddr("192.168.137.100")},nil}
 backend:=fakeIndependentBackend{func(context.Context,cameraIdentity,cameraLocation)(independentSession,error){calls.Add(1);return nil,errors.New("unexpected")}}
 r,e:=startCameraSession(context.Background(),id,locate,backend,time.Second);if e!=nil{t.Fatal(e)}
 waitForSession(t,func()bool{return r.snapshot().Status=="reconnecting"});r.stop()
 if calls.Load()!=0{t.Fatal("wrong identity connected")}
 if validSessionJPEG([]byte("not jpeg")){t.Fatal("invalid image accepted")}
 if _,e=startCameraSession(context.Background(),id,locate,nil,time.Second);e==nil{t.Fatal("unavailable backend accepted")}
}
