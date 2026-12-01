package main
import("bytes";"encoding/binary";"net/netip";"testing")
func relayTestPacket(seq uint32,data []byte)[]byte{
 p:=makeEtherIP(6,[2]uint16{52444,1444},data)
 binary.BigEndian.PutUint32(p[38:42],seq)
 return p
}
func TestSplitRelayTCPHeadersAndRetransmit(t *testing.T){
 var buf bytes.Buffer
 if e:=writeControl(&buf,ControlFrame{Kind:11,Body:bytes.Repeat([]byte{0x78,0x56,0x34,0x12},9)});e!=nil{t.Fatal(e)}
 if e:=writeControl(&buf,ControlFrame{Kind:16,Body:[]byte("relay")});e!=nil{t.Fatal(e)}
 all:=buf.Bytes();scanner:=newRelayStreamAudit()
 stats:=Stats{ControlKinds:map[uint16]int{}}
 ip:=netip.MustParseAddr("192.168.137.115")
 feed:=func(start,end int){scanner.consumePacket(&stats,relayTestPacket(uint32(1000+start),all[start:end]),ip)}
 feed(0,3);feed(3,9);feed(3,9);feed(9,25);feed(25,len(all))
 if stats.ControlHeaders!=2||stats.ControlKinds[11]!=1||stats.ControlKinds[16]!=1{t.Fatalf("split/retransmitted relay framing: %+v",stats)}
}
func TestRelayStreamGapAndWrongSource(t *testing.T){
 scanner:=newRelayStreamAudit();stats:=Stats{ControlKinds:map[uint16]int{}}
 ip:=netip.MustParseAddr("192.168.137.115")
 scanner.consumePacket(&stats,relayTestPacket(100,magic[:3]),ip)
 var buf bytes.Buffer
 if e:=writeControl(&buf,ControlFrame{Kind:4,Body:[]byte{0}});e!=nil{t.Fatal(e)}
 scanner.consumePacket(&stats,relayTestPacket(110,buf.Bytes()),ip)
 if stats.ControlHeaders!=1||stats.ControlKinds[4]!=1{t.Fatal(stats)}
 scanner.consumePacket(&stats,relayTestPacket(150,buf.Bytes()),netip.MustParseAddr("192.168.137.120"))
 if stats.ControlHeaders!=1{t.Fatal("Accepted wrong camera source")}
}
