package main
import("bytes";"encoding/binary";"image";"image/jpeg";"net/netip";"testing")
func sampleJPEG(t *testing.T)[]byte{t.Helper();var b bytes.Buffer;if e:=jpeg.Encode(&b,image.NewRGBA(image.Rect(0,0,32,24)),nil);e!=nil{t.Fatal(e)};return b.Bytes()}
func testPacket(proto byte,body []byte,vlan bool,src [4]byte)[]byte{
 off:=14;if vlan{off=18};p:=make([]byte,off+20+len(body));if vlan{p[12]=0x81};p[off-2]=8;ip:=p[off:];ip[0]=0x45;ip[9]=proto;binary.BigEndian.PutUint16(ip[2:4],uint16(len(ip)));copy(ip[12:16],src[:]);copy(ip[16:20],[]byte{192,168,137,1});copy(ip[20:],body);return p
}
func tcpTest(seq uint32,p []byte)[]byte{b:=make([]byte,20+len(p));binary.BigEndian.PutUint16(b[:2],1000);binary.BigEndian.PutUint16(b[2:4],2000);binary.BigEndian.PutUint32(b[4:8],seq);b[12]=0x50;copy(b[20:],p);return b}
func udpTest(idx,total int,p []byte)[]byte{off:=14;if idx==0{off=15};d:=make([]byte,off+len(p));d[0]=9;d[1]=13;d[4]=1;d[7]=2;binary.BigEndian.PutUint16(d[8:10],uint16(len(d)-6));binary.BigEndian.PutUint16(d[10:12],uint16(idx));binary.BigEndian.PutUint16(d[12:14],uint16(total));copy(d[off:],p);b:=make([]byte,8+len(d));binary.BigEndian.PutUint16(b[:2],1000);binary.BigEndian.PutUint16(b[2:4],2000);binary.BigEndian.PutUint16(b[4:6],uint16(len(b)));copy(b[8:],d);return b}
func TestNativePacketFrames(t *testing.T){
 src:=[4]byte{192,168,137,115};j:=sampleJPEG(t);split:=len(j)/2;d:=newPacketDecoder(netip.AddrFrom4(src),func(got []byte){if !bytes.Equal(got,j){t.Fatal("frame differs")}})
 d.packet(testPacket(6,tcpTest(1,j),true,[4]byte{192,168,137,116}));if d.frames!=0{t.Fatal("wrong source")}
 d.packet(testPacket(6,tcpTest(1,j[:split]),true,src));d.packet(testPacket(6,tcpTest(1,j[:split]),true,src));d.packet(testPacket(6,tcpTest(uint32(split+1),j[split:]),true,src));if d.frames!=1{t.Fatal(d.frames)}
 d.packet(testPacket(17,udpTest(1,2,j[split:]),true,src));d.packet(testPacket(17,udpTest(1,2,j[split:]),true,src));d.packet(testPacket(17,udpTest(0,2,j[:split]),true,src));if d.frames!=2{t.Fatal(d.frames)}
}
func TestCaptureFormatAndInterface(t *testing.T){
 d:=newPacketDecoder(netip.MustParseAddr("192.168.137.115"),nil);if decodePacketCapture(bytes.NewReader(make([]byte,24)),d)==nil{t.Fatal("bad pcap accepted")};if n,e:=captureIndex("1. device (Other)\n4. device (Local Area Connection* 10)\n","Local Area Connection* 10");e!=nil||n!="4"{t.Fatal(n,e)};if _,e:=captureIndex("1. device (Other)","");e==nil{t.Fatal("accepted unknown adapter")}
}
