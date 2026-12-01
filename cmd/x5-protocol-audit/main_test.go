package main

import(
 "bytes"
 "encoding/binary"
 "io"
 "net/netip"
 "testing"
)
func TestRelayFramingRoundTrip(t *testing.T){
 for _,n:=range []int{0,8,32,80,672,15244}{
  f:=ControlFrame{Kind:0xc,Body:bytes.Repeat([]byte{0xa1},n)}
  var b bytes.Buffer
  if e:=writeControl(&b,f);e!=nil{t.Fatal(e)}
  got,e:=readControl(&b)
  if e!=nil||got.Kind!=f.Kind||!bytes.Equal(got.Body,f.Body){t.Fatal(n,got,e)}
 }
 for _,data:=range [][]byte{{0,1,2,3,0,0,0,0},{0x78,0x56,0x34,0x12,0,0,32,0}}{
  if _,e:=readControl(bytes.NewReader(data));e==nil{t.Fatal("bad frame accepted")}
 }
 if _,e:=readControl(bytes.NewReader([]byte{}));e!=io.EOF{t.Fatal(e)}
}
func TestVPTNSignatures(t *testing.T){
 for _,d:=range [][]byte{[]byte("\x22\x1aVPTN..."),[]byte("\x49VPTN...")}{if !vptn(d){t.Fatalf("not recognized %x",d)}}
 if vptn([]byte("random")){t.Fatal("false VPTN")}
}
func makeEtherIP(proto byte,ports [2]uint16,data []byte)[]byte{
 h:=20;tcp:=8;if proto==6{tcp=20}
 p:=make([]byte,14+h+tcp+len(data))
 p[12],p[13]=8,0;p[14]=0x45;p[23]=proto
 binary.BigEndian.PutUint16(p[16:18],uint16(h+tcp+len(data)))
 copy(p[26:30],[]byte{192,168,137,115})
 copy(p[30:34],[]byte{192,168,137,1})
 o:=p[34:];binary.BigEndian.PutUint16(o[0:2],ports[0]);binary.BigEndian.PutUint16(o[2:4],ports[1])
 if proto==17{binary.BigEndian.PutUint16(o[4:6],uint16(tcp+len(data)))} else{o[12]=0x50}
 copy(o[tcp:],data)
 return p
}
func makePCAPNGPacket(p []byte)[]byte{
 var out bytes.Buffer
 block:=func(typ uint32,body []byte){
  size:=uint32(8+len(body)+4)
  binary.Write(&out,binary.LittleEndian,typ);binary.Write(&out,binary.LittleEndian,size)
  out.Write(body);binary.Write(&out,binary.LittleEndian,size)
 }
 section:=make([]byte,16)
 copy(section[:4],[]byte{0x4d,0x3c,0x2b,0x1a})
 section[4]=1
 block(0x0a0d0d0a,section)
 iface:=make([]byte,8);binary.LittleEndian.PutUint16(iface[:2],1);block(1,iface)
 body:=make([]byte,20+len(p)+((4-len(p)%4)%4))
 binary.LittleEndian.PutUint32(body[12:16],uint32(len(p)))
 binary.LittleEndian.PutUint32(body[16:20],uint32(len(p)))
 copy(body[20:],p);block(6,body)
 return out.Bytes()
}
func TestOfflineAudit(t *testing.T){
 p:=makeEtherIP(17,[2]uint16{65530,65200},[]byte("\x22\x1aVPTNxxxx"))
 stats,e:=auditPCAPNG(bytes.NewReader(makePCAPNGPacket(p)),netip.MustParseAddr("192.168.137.115"))
 if e!=nil||stats.Packets!=1||stats.CameraPackets!=1||stats.DiscoveryVPTN!=1{t.Fatal(stats,e)}
 stats,e=auditPCAPNG(bytes.NewReader(makePCAPNGPacket(p)),netip.MustParseAddr("192.168.137.200"))
 if e!=nil||stats.CameraPackets!=0{t.Fatal(stats,e)}
 var ctl bytes.Buffer
 if e:=writeControl(&ctl,ControlFrame{Kind:16,Body:make([]byte,80)});e!=nil{t.Fatal(e)}
 p=makeEtherIP(6,[2]uint16{52444,1444},ctl.Bytes())
 stats,e=auditPCAPNG(bytes.NewReader(makePCAPNGPacket(p)),netip.MustParseAddr("192.168.137.115"))
 if e!=nil||stats.ControlHeaders!=1||stats.ControlKinds[16]!=1{t.Fatal(stats,e)}
}
