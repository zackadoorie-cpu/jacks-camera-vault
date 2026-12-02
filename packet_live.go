package main

import (
 "bytes"
 "context"
 "errors"
 "fmt"
 "image/jpeg"
 "image/png"
 "io"
 "net"
 "net/netip"
 "os"
 "os/exec"
 "path/filepath"
 "runtime"
 "strconv"
 "strings"
 "sync"
 "time"
)

type packetLive struct { mu sync.Mutex; latest []byte; last time.Time; err error; cancel context.CancelFunc; done chan struct{}; evidence *protocolEvidence }

func findDumpcap() string {
 if runtime.GOOS!="windows" {return ""}
 for _,root:=range []string{os.Getenv("ProgramFiles"),os.Getenv("ProgramFiles(x86)")}{
  if root!="" {p:=filepath.Join(root,"Wireshark","dumpcap.exe");if st,e:=os.Stat(p);e==nil&&!st.IsDir(){return p}}
 }
 if p,e:=exec.LookPath("dumpcap.exe");e==nil{return p};return ""
}
func hotspotName() string {
 ifaces,_:=net.Interfaces()
 for _,i:=range ifaces {addrs,_:=i.Addrs();for _,a:=range addrs{p,e:=netip.ParsePrefix(a.String());if e==nil&&p.Addr()==netip.MustParseAddr("192.168.137.1"){return i.Name}}}
 return ""
}
func captureIndex(list, name string) (string,error) {
 if name==""{return "",errors.New("Windows mobile hotspot interface not found")}
 for _,line:=range strings.Split(list,"\n"){
  line=strings.TrimSpace(line);dot:=strings.IndexByte(line,'.');if dot<1{continue}
  if !strings.HasSuffix(strings.ToLower(line),"("+strings.ToLower(name)+")"){continue}
  num:=line[:dot];if n,e:=strconv.Atoi(num);e==nil&&n>0{return num,nil}
 }
 return "",errors.New("Hotspot interface not available to Npcap; check Wireshark capture access")
}
func openPacketLive(ip netip.Addr) (*packetLive,error) {
 if !ip.Is4()||!ip.IsPrivate(){return nil,errors.New("Only a private IPv4 camera address is allowed")}
 dump:=findDumpcap();if dump==""{return nil,errors.New("Wireshark dumpcap not found; install Wireshark with Npcap")}
 name:=hotspotName()
 ctx,cancel:=context.WithTimeout(context.Background(),8*time.Second)
 list:=exec.CommandContext(ctx,dump,"-D");hide(list);out,e:=list.Output();cancel()
 if e!=nil{return nil,errors.New("Cannot enumerate capture interfaces; check Npcap installation and access")}
 index,e:=captureIndex(string(out),name);if e!=nil{return nil,e}
 ctx,cancel=context.WithCancel(context.Background())
 filter:="(src host "+ip.String()+" and (tcp or udp)) or (vlan and src host "+ip.String()+" and (tcp or udp))"
 cmd:=exec.CommandContext(ctx,dump,"-i",index,"-p","-q","-P","-f",filter,"-w","-");hide(cmd)
 stdout,e:=cmd.StdoutPipe();if e!=nil{cancel();return nil,e}
 cmd.Stderr=io.Discard
 if e=cmd.Start();e!=nil{cancel();return nil,errors.New("Could not start Npcap capture")}
 s:=&packetLive{cancel:cancel,done:make(chan struct{}),evidence:newProtocolEvidence()}
 go func(){defer close(s.done);d:=newPacketDecoder(ip,func(j []byte){s.mu.Lock();s.latest=j;s.last=time.Now();s.mu.Unlock()});d.evidence=s.evidence;err:=decodePacketCapture(stdout,d);if err!=nil{cancel()};wait:=cmd.Wait();s.mu.Lock();defer s.mu.Unlock();s.latest=nil;if ctx.Err()==nil {s.err=fmt.Errorf("Camera capture stopped (%v; %v). Check Wireshark capture access.",err,wait)} else if err!=nil{s.err=errors.New("Camera capture ended; check Npcap permissions and interface")}}()
 return s,nil
}
func(s *packetLive) close(){s.cancel();<-s.done}
func(s *packetLive) frame()([]byte,error){
 s.mu.Lock();j,last,err:=s.latest,s.last,s.err;s.mu.Unlock()
 if err!=nil{return nil,err};if len(j)==0||time.Since(last)>3*time.Second{return nil,errors.New("Waiting for original camera frames; open the authorized live view in Vue990 on the hotspot")}
 im,e:=jpeg.Decode(bytes.NewReader(j));if e!=nil{return nil,e};var out bytes.Buffer;e=png.Encode(&out,im);return out.Bytes(),e
}
