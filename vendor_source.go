package main

import (
 "bytes"
 "encoding/binary"
 "encoding/json"
 "errors"
 "image/jpeg"
 "image/png"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "regexp"
 "strings"
 "sync"
 "time"
)

type vendorConfig struct {
 UID string `json:"uid"`
 User string `json:"user"`
 Password string `json:"password"`
 Authorized bool `json:"authorized"`
}
var vendorUID = regexp.MustCompile("^[A-Za-z0-9_-]{5,128}$")
func (c vendorConfig) validate() error {
 if !c.Authorized {return errors.New("Confirm this is your own authorized camera")}
 if !vendorUID.MatchString(c.UID) {return errors.New("Enter the camera device ID")}
 if strings.TrimSpace(c.User)==""||len(c.User)>128||len(c.Password)>256||strings.ContainsAny(c.User+c.Password,"\x00\r\n"){return errors.New("Enter the camera account and its actual password (blank only if intentionally configured)")}
 return nil
}
type vendorHostProcess struct {
 cmd *exec.Cmd
 stdin io.WriteCloser
 done chan struct{}
 dir string
}
type vendorSource struct {
 op sync.Mutex
 mu sync.Mutex
 process *vendorHostProcess
 last []byte
 at time.Time
 message string
}
var vendorMessages = map[string]string{
 "initializing":"Initializing Windows vendor SDK",
 "connecting":"Connecting to camera through vendor SDK",
 "waiting_frame":"SDK reports connected; waiting for a valid camera image",
 "connection_lost":"Camera connection lost; SDK reconnect pending",
 "sdk_not_connected":"Legacy VStarcam SDK did not connect to this camera. X5/BK-series support is unverified; this is not a video-decoding or password-confirmation error.",
 "missing_runtime":"Official 32-bit VStarcam ActiveX runtime is not installed. Install it from the vendor SDK package.",
 "sdk_error":"Windows SDK initialization or camera call failed",
 "bad_config":"Camera settings rejected by helper",
}
func readVendorMessage(r io.Reader)(byte,[]byte,error){
 var h [5]byte
 if _,e:=io.ReadFull(r,h[:]);e!=nil{return 0,nil,e}
 n:=binary.LittleEndian.Uint32(h[1:])
 if (h[0]!=1&&h[0]!=2)||n==0||n>maxPacketJPEG||(h[0]==2&&n>128){return 0,nil,errors.New("Invalid SDK message")}
 b:=make([]byte,n);_,e:=io.ReadFull(r,b);return h[0],b,e
}
func(v *vendorSource) stopLocked(){
 v.mu.Lock();p:=v.process;v.mu.Unlock()
 if p!=nil {
  _=p.stdin.Close()
  select{case <-p.done:case <-time.After(2*time.Second):_ = p.cmd.Process.Kill();<-p.done}
 }
 v.mu.Lock();v.process=nil;v.last=nil;v.at=time.Time{};v.message="Camera disconnected";v.mu.Unlock()
}
func(v *vendorSource) stop(){v.op.Lock();defer v.op.Unlock();v.stopLocked()}
func(v *vendorSource) start(c vendorConfig)error{
 if e:=c.validate();e!=nil{return e}
 if len(vendorHostPayload)==0{return errors.New("This build does not contain the Windows SDK host")}
 v.op.Lock();defer v.op.Unlock()
 v.stopLocked()
 dir,e:=os.MkdirTemp("","CameraVaultSDK-");if e!=nil{return errors.New("Cannot create private SDK workspace")}
 ok:=false
 defer func(){if !ok{os.RemoveAll(dir)}}()
 exe:=filepath.Join(dir,"vendorhost.exe")
 if e=os.WriteFile(exe,vendorHostPayload,0700);e!=nil{return errors.New("Cannot prepare Windows SDK host")}
 cmd:=exec.Command(exe);hide(cmd)
 cmd.Dir=dir;cmd.Stderr=io.Discard
 in,e:=cmd.StdinPipe();if e!=nil{return e}
 out,e:=cmd.StdoutPipe();if e!=nil{in.Close();return e}
 if e=cmd.Start();e!=nil{in.Close();return errors.New("Cannot launch Windows SDK host")}
 p:=&vendorHostProcess{cmd:cmd,stdin:in,done:make(chan struct{}),dir:dir}
 v.mu.Lock();v.process=p;v.last=nil;v.at=time.Time{};v.message="Starting Windows SDK";v.mu.Unlock()
 go v.consume(p,out)
 go v.watch(p)
 ok=true
 // Credentials travel only via the child's anonymous stdin pipe, not args, files or logs.
 e=json.NewEncoder(in).Encode(map[string]string{"uid":c.UID,"user":c.User,"password":c.Password,"directory":dir})
 if e!=nil{v.stopLocked();return errors.New("Windows SDK host rejected settings")}
 return nil
}
func(v *vendorSource) consume(p *vendorHostProcess,r io.Reader){
 defer close(p.done)
 defer os.RemoveAll(p.dir)
 defer p.stdin.Close()
 final:="Windows SDK host exited before receiving a valid camera frame"
 for {
  kind,b,e:=readVendorMessage(r)
  if e!=nil {if e!=io.EOF&&e!=io.ErrUnexpectedEOF{_ = p.cmd.Process.Kill()};break}
  v.mu.Lock()
  if kind==2 {
   if msg,ok:=vendorMessages[string(b)];ok{
    v.message=msg
    if string(b)=="missing_runtime"||string(b)=="sdk_error"||string(b)=="bad_config"||string(b)=="sdk_not_connected"{final=msg}
    if string(b)=="connection_lost"||string(b)=="connecting"||string(b)=="missing_runtime"||string(b)=="sdk_error"||string(b)=="sdk_not_connected"{v.last=nil;v.at=time.Time{}}
   }
  }else if validSessionJPEG(b){v.last=b;v.at=time.Now();v.message="Live via Windows SDK";final="Windows SDK stream ended"}
  v.mu.Unlock()
 }
 _=p.cmd.Wait()
 v.mu.Lock()
 if v.process==p{
  if v.message!="Connection timed out: no valid SDK camera frames" {v.message=final}
  v.last=nil;v.at=time.Time{}
 }
 v.mu.Unlock()
}
func(v *vendorSource) watch(p *vendorHostProcess){
 timer:=time.NewTicker(time.Second);defer timer.Stop()
 started:=time.Now()
 for {
  select{case <-p.done:return;case <-timer.C:
   v.mu.Lock()
   expired:=v.process==p&&((v.at.IsZero()&&time.Since(started)>50*time.Second)||(!v.at.IsZero()&&time.Since(v.at)>20*time.Second))
   if expired {v.message="Connection timed out: no valid SDK camera frames";v.last=nil;v.at=time.Time{}}
   v.mu.Unlock()
   if expired{_ = p.cmd.Process.Kill();return}
  }
 }
}
func(v *vendorSource) frame()([]byte,error){
 v.mu.Lock();data,at,msg:=v.last,v.at,v.message;v.mu.Unlock()
 if len(data)==0||time.Since(at)>5*time.Second {
  if msg=="" {msg="Connect your camera using its device ID and credentials"}
  if msg=="Live via Windows SDK"{msg="Waiting for fresh SDK camera frame"}
  return nil,errors.New(msg)
 }
 im,e:=jpeg.Decode(bytes.NewReader(data));if e!=nil{return nil,e}
 var out bytes.Buffer;e=png.Encode(&out,im);return out.Bytes(),e
}
func(v *vendorSource) status()string{v.mu.Lock();defer v.mu.Unlock();return v.message}
