package main

// XQP2P local transport experiment. Frame structure and discovery sequence
// are independently implemented from publicly documented iLnk wire packets.
// No proprietary vendor binary, account token or device identifier is embedded.
// The X5 firmware may expose a different XQP2P variant; this is a real
// connection attempt, NOT verified physical compatibility.
import (
 "bytes"
 "context"
 "encoding/binary"
 "errors"
 "image/jpeg"
 "image/png"
 "net"
 "net/netip"
 "strings"
 "sync"
 "time"
)

const xqpLANPort = 32108
const xqpMaxJPEG = 4<<20

// Terminal discovery failure: retrying the identical LAN handshake does not
// help this firmware and must not keep the app in a silent polling loop.
var errXQPDiscoveryUnsupported = errors.New("X5 did not respond to legacy iLnk LAN discovery (UDP/32108). This test did not reach login or check your password. Use original-frame mode 3 with an authorized Vue990 session; independent cloud routing is not implemented.")

func shouldRetryXQP(e error) bool {
 return e != nil && !errors.Is(e,errXQPDiscoveryUnsupported)
}

type xqpConfig struct {
 IP string `json:"ip"`
 User string `json:"user"`
 Password string `json:"password"`
 Authorized bool `json:"authorized"`
}
func(c xqpConfig) validate()error{
 ip,e:=netip.ParseAddr(strings.TrimSpace(c.IP))
 if e!=nil||!ip.Is4()||!ip.IsPrivate()||ip.IsLoopback()||ip.IsUnspecified(){return errors.New("Enter your camera's private IPv4 address")}
 if !c.Authorized{return errors.New("Confirm this is your own authorized camera")}
 if len(c.User)<1||len(c.User)>31||len(c.Password)>127||strings.ContainsAny(c.User+c.Password,"\x00\r\n"){return errors.New("Enter your camera account and its actual password")}
 return nil
}
type xqpSource struct {
 op sync.Mutex
 mu sync.RWMutex
 cancel context.CancelFunc
 done chan struct{}
 state string
 jpeg []byte
 at time.Time
}
func(s *xqpSource) report(state string){
 s.mu.Lock()
 if state!="Streaming original JPEG frames" {s.jpeg=nil;s.at=time.Time{}}
 s.state=state
 s.mu.Unlock()
}
func(s *xqpSource) status()string{s.mu.RLock();defer s.mu.RUnlock();return s.state}
func(s *xqpSource) start(c xqpConfig)error{
 if e:=c.validate();e!=nil{return e}
 s.op.Lock();defer s.op.Unlock()
 s.stopLocked()
 ctx,cancel:=context.WithCancel(context.Background())
 s.mu.Lock()
 s.cancel=cancel;s.done=make(chan struct{});s.state="Searching local XQP2P camera";s.jpeg=nil;s.at=time.Time{}
 done:=s.done
 s.mu.Unlock()
 go func(){defer close(done);s.run(ctx,c)}()
 return nil
}
func(s *xqpSource) stopLocked(){
 s.mu.RLock();cancel,done:=s.cancel,s.done;s.mu.RUnlock()
 if cancel!=nil{cancel();if done!=nil{<-done}}
 s.mu.Lock();s.cancel=nil;s.done=nil;s.state="Disconnected";s.jpeg=nil;s.at=time.Time{};s.mu.Unlock()
}
func(s *xqpSource) stop(){s.op.Lock();defer s.op.Unlock();s.stopLocked()}
func(s *xqpSource) publish(j []byte){
 if len(j)<64||len(j)>xqpMaxJPEG||!bytes.HasPrefix(j,[]byte{0xff,0xd8})||!bytes.HasSuffix(j,[]byte{0xff,0xd9}){return}
 cfg,e:=jpeg.DecodeConfig(bytes.NewReader(j))
 if e!=nil||cfg.Width<1||cfg.Height<1||cfg.Width>4096||cfg.Height>4096{return}
 if _,e=jpeg.Decode(bytes.NewReader(j));e!=nil{return}
 s.mu.Lock();s.jpeg=append([]byte(nil),j...);s.at=time.Now();s.state="Streaming original JPEG frames";s.mu.Unlock()
}
func(s *xqpSource) frame()([]byte,error){
 s.mu.RLock();j,at,msg:=s.jpeg,s.at,s.state;s.mu.RUnlock()
 if len(j)==0||time.Since(at)>4*time.Second {
  if msg=="" {msg="Not connected to camera"}
  return nil,errors.New(msg)
 }
 img,e:=jpeg.Decode(bytes.NewReader(j));if e!=nil{return nil,e}
 var buf bytes.Buffer;e=png.Encode(&buf,img);return buf.Bytes(),e
}
func(s *xqpSource) run(ctx context.Context,c xqpConfig){
 for ctx.Err()==nil{
  e:=s.connectOnce(ctx,c)
  if ctx.Err()!=nil{return}
  if e!=nil {
   s.report(e.Error())
   if !shouldRetryXQP(e) { return }
  }
  timer:=time.NewTimer(3*time.Second)
  select{case <-ctx.Done():timer.Stop();return;case <-timer.C:}
 }
}
func xqpControl(kind uint16)[]byte{
 pkt:=make([]byte,4);binary.BigEndian.PutUint16(pkt[:2],kind);return pkt
}
func xqpToggleRotate(dst []byte,shift int,decode bool){
 n:=len(dst);if n==0{return}
 if shift>n{shift=n}
 tmp:=make([]byte,n)
 for i,v:=range dst{if v&1==1{tmp[i]=v-1}else{tmp[i]=v+1}}
 for i:=range dst{
  if decode{dst[i]=tmp[(i+n-shift)%n]}else{dst[i]=tmp[(i+shift)%n]}
 }
}
func xqpDataWrite(seq,cmd,dest uint16,ticket [4]byte,payload []byte)[]byte{
 p:=make([]byte,20+len(payload))
 binary.BigEndian.PutUint16(p[0:2],0xf1d0)
 binary.BigEndian.PutUint16(p[2:4],uint16(len(p)-4))
 p[4]=0xd1
 binary.BigEndian.PutUint16(p[6:8],seq)
 binary.BigEndian.PutUint16(p[8:10],0x110a)
 binary.BigEndian.PutUint16(p[10:12],cmd)
 binary.LittleEndian.PutUint16(p[12:14],uint16(4+len(payload)))
 binary.BigEndian.PutUint16(p[14:16],dest)
 copy(p[16:20],ticket[:])
 copy(p[20:],payload)
 if len(payload)>4{xqpToggleRotate(p[20:],4,false)}
 return p
}
func xqpDataAck(pkt []byte)[]byte{
 ack:=make([]byte,32)
 binary.BigEndian.PutUint16(ack[0:2],0xf1d1)
 binary.BigEndian.PutUint16(ack[2:4],6)
 ack[4]=0xd2;ack[5]=pkt[5]
 binary.BigEndian.PutUint16(ack[6:8],1)
 copy(ack[8:10],pkt[6:8])
 return ack
}
type xqpAssembler struct{
 data []byte
 seq uint16
 hasSeq bool
 bad bool
}
func (a *xqpAssembler) add(pkt []byte,publish func([]byte)){
 if len(pkt)<12||pkt[5]!=1{return}
 seq:=binary.BigEndian.Uint16(pkt[6:8])
 b:=pkt[8:]
 fresh:=false
 if bytes.HasPrefix(b,[]byte{0x55,0xaa,0x15,0xa8}){
  if len(pkt)<41||pkt[12]!=3{return}
  b=pkt[40:];fresh=true
 }else if bytes.HasPrefix(b,[]byte{0xff,0xd8,0xff}) {fresh=true}
 if fresh{
  if len(a.data)>0&&!a.bad{publish(a.data)}
  a.data=nil;a.bad=false;a.seq=seq;a.hasSeq=true
 }else if a.hasSeq{
  if uint16(seq-a.seq)==0||uint16(seq-a.seq)>0x8000{return}
  if uint16(seq-a.seq)>1{a.bad=true}
  a.seq=seq
 }else{return}
 if a.bad||len(b)>xqpMaxJPEG-len(a.data){a.data=nil;a.bad=true;return}
 a.data=append(a.data,b...)
 if bytes.HasSuffix(a.data,[]byte{0xff,0xd9}) {
  if !a.bad{publish(a.data)}
  a.data=nil;a.bad=false;a.hasSeq=false
 }
}
func(s *xqpSource) connectOnce(ctx context.Context,c xqpConfig)error{
 ip:=net.ParseIP(c.IP)
 remote:=&net.UDPAddr{IP:ip,Port:xqpLANPort}
 local,broadcast,e:=xqpFindLANInterface(ip)
 if e!=nil{return e}
 conn,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:local})
 if e!=nil{return errors.New("Cannot open camera LAN connection on the camera-facing network adapter")}
 defer conn.Close()
 if e=enableUDPBroadcast(conn);e!=nil{return errors.New("Cannot enable LAN discovery broadcasts")}
 stopWait:=make(chan struct{})
 go func(){select{case <-ctx.Done():conn.Close();case <-stopWait:}}()
 defer close(stopWait)
 write:=func(buf []byte)error{_,e:=conn.WriteToUDP(buf,remote);return e}
 buf:=make([]byte,65535)
 var punch [20]byte
 gotPunch:=false
 deadline:=time.Now().Add(7*time.Second)
 next:=time.Time{}
 s.report("Discovering camera via XQP2P LAN (UDP/32108)")
 for time.Now().Before(deadline)&&ctx.Err()==nil{
  if time.Now().After(next){
   search:=xqpControl(0xf130)
   _=write(search)
   // Broadcast discovery is the normal documented iLnk behavior. It
   // reaches firmware that ignores unicast LanSearch. Authenticated
   // commands are NEVER broadcast; replies still must come from target.
   _,_=conn.WriteToUDP(search,&net.UDPAddr{IP:broadcast,Port:xqpLANPort})
   next=time.Now().Add(time.Second)
  }
  _=conn.SetReadDeadline(time.Now().Add(250*time.Millisecond))
  n,addr,err:=conn.ReadFromUDP(buf)
  if err!=nil{continue}
  if !addr.IP.Equal(remote.IP)||n<24||binary.BigEndian.Uint16(buf[:2])!=0xf141||binary.BigEndian.Uint16(buf[2:4])!=20{continue}
  copy(punch[:],buf[4:24]);gotPunch=true
  remote.Port=addr.Port;break
 }
 if !gotPunch{return errXQPDiscoveryUnsupported}
 // The camera-provided 20-byte device ID is used only for this session;
 // it is not logged, persisted or sent to unrelated endpoints.
 rdy:=make([]byte,24)
 binary.BigEndian.PutUint16(rdy[:2],0xf142)
 binary.BigEndian.PutUint16(rdy[2:4],20)
 copy(rdy[4:],punch[:])
 _=write(rdy)
 s.report("XQP2P camera found; negotiating login")
 next=time.Now().Add(20*time.Second)
 var ticket [4]byte
 var seq uint16
 loginSent:=false
 videoStarted:=false
 lastTraffic:=time.Now()
 asm:=&xqpAssembler{}
 lastLogin:=time.Time{}
 for ctx.Err()==nil {
  if time.Now().After(next) {
   if videoStarted{return errors.New("XQP2P video session timed out")}
   return errors.New("XQP2P login/stream negotiation timed out; camera variant may differ")
  }
  _=conn.SetReadDeadline(time.Now().Add(500*time.Millisecond))
  n,addr,err:=conn.ReadFromUDP(buf)
  if err!=nil{
   if ctx.Err()!=nil{return ctx.Err()}
   if loginSent&&!videoStarted&&time.Since(lastLogin)>2*time.Second{
    creds:=make([]byte,160);copy(creds[:32],c.User);copy(creds[32:],c.Password)
    _=write(xqpDataWrite(seq,0x2010,0xff00,ticket,creds));seq++;lastLogin=time.Now()
    for i:=range creds{creds[i]=0}
   }
   if time.Since(lastTraffic)>2*time.Second{_ = write(xqpControl(0xf1e0));lastTraffic=time.Now()}
   continue
  }
  if !addr.IP.Equal(remote.IP)||addr.Port!=remote.Port||n<4{continue}
  p:=buf[:n]
  declared:=int(binary.BigEndian.Uint16(p[2:4]))
  if declared>n-4{continue}
  kind:=binary.BigEndian.Uint16(p[:2])
  lastTraffic=time.Now()
  switch kind {
  case 0xf142:
   if !loginSent {
    creds:=make([]byte,160);copy(creds[:32],c.User);copy(creds[32:],c.Password)
    _=write(xqpDataWrite(seq,0x2010,0xff00,ticket,creds));seq++;lastLogin=time.Now();loginSent=true
    for i:=range creds{creds[i]=0}
    s.report("XQP2P login request sent; awaiting camera response")
   }
  case 0xf1e0:
   _=write(xqpControl(0xf1e1))
  case 0xf1d0:
   if n<20{continue}
   _=write(xqpDataAck(p))
   if p[5]==1 {
    if videoStarted{asm.add(p,s.publish);next=time.Now().Add(20*time.Second)}
    continue
   }
   if p[5]!=0||binary.BigEndian.Uint16(p[8:10])!=0x110a{continue}
   cmd:=binary.BigEndian.Uint16(p[10:12])
   if cmd==0x2011&&!videoStarted&&loginSent {
    if len(p)<28{continue}
    copy(ticket[:],p[24:28])
    // Receipt of a command is not an authentication guarantee; only
    // a valid camera-origin JPEG is accepted as stream success.
    s.report("XQP2P login reply received; requesting original JPEG frames")
    resolution:=[]byte{1,0,0,0,2,0,0,0}
    _=write(xqpDataWrite(seq,0x1830,0x0000,ticket,resolution));seq++
    _=write(xqpDataWrite(seq,0x1030,0x0000,ticket,nil));seq++
    videoStarted=true
    next=time.Now().Add(20*time.Second)
   }
  case 0xf1f0:return errors.New("Camera closed XQP2P session")
  }
 }
 return ctx.Err()
}
