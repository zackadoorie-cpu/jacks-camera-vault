package main
import (
 "bytes"
 "encoding/binary"
 "net/netip"
)
// Ephemeral per-flow TCP state. Endpoint keys and packet contents are never
// placed in Stats, logs, or output.
type relayStreamAudit struct {flows map[[12]byte]*relayFlow}
type relayFlow struct {nextSeq uint32; initialized bool; partial [8]byte; have int; bodyLeft int}
func newRelayStreamAudit()*relayStreamAudit{return &relayStreamAudit{flows:make(map[[12]byte]*relayFlow)}}
func(a *relayStreamAudit)consumePacket(s *Stats,p []byte,camera netip.Addr){
 if len(p)<14{return}
 typ:=binary.BigEndian.Uint16(p[12:14]);off:=14
 for typ==0x8100||typ==0x88a8{if len(p)<off+4{return};typ=binary.BigEndian.Uint16(p[off+2:off+4]);off+=4}
 if typ!=0x0800||len(p)<off+20{return}
 ip:=p[off:]
 if ip[0]>>4!=4||ip[9]!=6{return}
 h:=int(ip[0]&15)*4
 if h<20||len(ip)<h{return}
 n:=int(binary.BigEndian.Uint16(ip[2:4]));if n<h||n>len(ip)||binary.BigEndian.Uint16(ip[6:8])&0x3fff!=0{return}
 src:=netip.AddrFrom4([4]byte{ip[12],ip[13],ip[14],ip[15]})
 dst:=netip.AddrFrom4([4]byte{ip[16],ip[17],ip[18],ip[19]})
 if src!=camera&&dst!=camera{return}
 tcp:=ip[h:n]
 if len(tcp)<20{return}
 if binary.BigEndian.Uint16(tcp[:2])!=1444&&binary.BigEndian.Uint16(tcp[2:4])!=1444{return}
 th:=int(tcp[12]>>4)*4;if th<20||th>len(tcp){return}
 data:=tcp[th:];if len(data)==0{return}
 var key [12]byte
 copy(key[0:4],ip[12:16]);copy(key[4:8],ip[16:20]);copy(key[8:10],tcp[:2]);copy(key[10:12],tcp[2:4])
 flow:=a.flows[key]
 if flow==nil{if len(a.flows)>=128{a.flows=make(map[[12]byte]*relayFlow)};flow=&relayFlow{};a.flows[key]=flow}
 seq:=binary.BigEndian.Uint32(tcp[4:8]);if tcp[13]&0x02!=0{seq++}
 flow.accept(s,seq,data,tcp[13]&0x02!=0)
}
func(f *relayFlow)accept(s *Stats,seq uint32,data []byte,syn bool){
 if syn||!f.initialized{f.initialized=true;f.nextSeq=seq;f.have=0;f.bodyLeft=0}
 delta:=int32(seq-f.nextSeq)
 if delta>0{f.have=0;f.bodyLeft=0}else if delta<0{overlap:=int64(-delta);if overlap>=int64(len(data)){return};data=data[int(overlap):];seq+=uint32(overlap)}
 f.nextSeq=seq+uint32(len(data));f.feed(s,data)
}
func(f *relayFlow)feed(s *Stats,data []byte){
 for len(data)>0{
  if f.bodyLeft>0{skip:=len(data);if skip>f.bodyLeft{skip=f.bodyLeft};f.bodyLeft-=skip;data=data[skip:];continue}
  f.partial[f.have]=data[0];f.have++;data=data[1:]
  if f.have<8{continue}
  if !bytes.Equal(f.partial[:4],magic)||int(binary.LittleEndian.Uint16(f.partial[6:8]))>maxControl{copy(f.partial[:7],f.partial[1:8]);f.have=7;continue}
  kind:=binary.LittleEndian.Uint16(f.partial[4:6]);f.bodyLeft=int(binary.LittleEndian.Uint16(f.partial[6:8]));f.have=0
  s.ControlHeaders++;if s.ControlKinds==nil{s.ControlKinds=make(map[uint16]int)};s.ControlKinds[kind]++
 }
}
