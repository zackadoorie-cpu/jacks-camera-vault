package main

import (
 "context"
 "errors"
 "image/jpeg"
 "bytes"
 "sync"
 "time"
)

// A backend must authenticate the enrolled camera before returning a session.
// The manager never treats an address, discovery response, or captured frame
// from an unrelated session as proof of authentication.
type independentBackend interface {
 Connect(context.Context, cameraIdentity, cameraLocation) (independentSession,error)
}
type independentSession interface {
 // NextJPEG must respect context cancellation. Close must unblock any pending read.
 NextJPEG(context.Context) ([]byte,error)
 Close() error
}
type cameraSessionState struct {
 Status string
 LastFrame time.Time
 Frames uint64
}
type cameraSessionRunner struct {
 mu sync.RWMutex
 state cameraSessionState
 frame []byte
 cancel context.CancelFunc
 done chan struct{}
}
type cameraLocator func(context.Context,cameraIdentity)(cameraLocation,error)
func startCameraSession(ctx context.Context, id cameraIdentity, locate cameraLocator, backend independentBackend, retry time.Duration) (*cameraSessionRunner,error) {
 if backend==nil||locate==nil{return nil,errors.New("Independent camera backend is unavailable")}
 if _,e:=normalizeCameraMAC(id.MAC);e!=nil{return nil,e}
 if retry<time.Millisecond{retry=time.Second}
 ctx,cancel:=context.WithCancel(ctx)
 r:=&cameraSessionRunner{state:cameraSessionState{Status:"discovering"},cancel:cancel,done:make(chan struct{})}
 go r.run(ctx,id,locate,backend,retry)
 return r,nil
}
func(r *cameraSessionRunner) transition(status string){
 r.mu.Lock();defer r.mu.Unlock()
 r.state.Status=status
 if status!="streaming" {r.frame=nil;r.state.LastFrame=time.Time{}}
}
func(r *cameraSessionRunner) run(ctx context.Context,id cameraIdentity,locate cameraLocator,backend independentBackend,retry time.Duration){
 defer close(r.done)
 defer r.transition("stopped")
 expected,_:=normalizeCameraMAC(id.MAC)
 for ctx.Err()==nil {
  r.transition("discovering")
  resolveCtx,cancel:=context.WithTimeout(ctx,8*time.Second)
  location,e:=locate(resolveCtx,id);cancel()
  actual,_:=normalizeCameraMAC(location.MAC)
  if e==nil && actual==expected && location.IP.Is4() && location.IP.IsPrivate() {
   r.transition("connecting")
   connectCtx,cancel:=context.WithTimeout(ctx,20*time.Second)
   session,e:=backend.Connect(connectCtx,id,location);cancel()
   if e==nil&&session!=nil{
    r.transition("waiting for frame")
    r.readSession(ctx,session)
   }else if session!=nil{session.Close()}
  }
  if ctx.Err()!=nil{return}
  r.transition("reconnecting")
  timer:=time.NewTimer(retry)
  select{case <-ctx.Done():timer.Stop();return;case <-timer.C:}
 }
}
func(r *cameraSessionRunner) readSession(ctx context.Context,s independentSession){
 // Close on shutdown even if a backend read is still unwinding.
 done:=make(chan struct{})
 var once sync.Once
 closeSession:=func(){once.Do(func(){s.Close()})}
 go func(){select{case <-ctx.Done():closeSession();case <-done:}}()
 defer close(done)
 defer closeSession()
 for ctx.Err()==nil{
  readCtx,cancel:=context.WithTimeout(ctx,5*time.Second)
  data,e:=s.NextJPEG(readCtx);cancel()
  if e!=nil||ctx.Err()!=nil{return}
  if !validSessionJPEG(data){return}
  r.mu.Lock()
  r.frame=append([]byte(nil),data...)
  r.state.Status="streaming"
  r.state.LastFrame=time.Now()
  r.state.Frames++
  r.mu.Unlock()
 }
}
func validSessionJPEG(data []byte)bool{
 if len(data)==0||len(data)>maxPacketJPEG{return false}
 c,e:=jpeg.DecodeConfig(bytes.NewReader(data))
 if e!=nil||c.Width<1||c.Height<1||c.Width>4096||c.Height>4096{return false}
 _,e=jpeg.Decode(bytes.NewReader(data))
 return e==nil
}
func(r *cameraSessionRunner) snapshot() cameraSessionState{
 r.mu.RLock();defer r.mu.RUnlock();return r.state
}
func(r *cameraSessionRunner) latestJPEG()([]byte,error){
 r.mu.RLock();defer r.mu.RUnlock()
 if r.state.Status!="streaming"||len(r.frame)==0||time.Since(r.state.LastFrame)>5*time.Second{return nil,errors.New("No fresh authenticated frame")}
 return append([]byte(nil),r.frame...),nil
}
func(r *cameraSessionRunner) stop(){r.cancel();<-r.done}
