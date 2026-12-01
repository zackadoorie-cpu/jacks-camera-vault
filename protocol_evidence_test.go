package main
import("bytes";"encoding/binary";"net/netip";"sync";"testing")
func evidenceUDP(sp,dp uint16,payload []byte)[]byte{
 t:=make([]byte,8+len(payload))
 binary.BigEndian.PutUint16(t[:2],sp)
 binary.BigEndian.PutUint16(t[2:4],dp)
 binary.BigEndian.PutUint16(t[4:6],uint16(len(t)))
 copy(t[8:],payload)
 return testPacket(17,t,false,[4]byte{192,168,137,115})
}
func evidenceTCP(seq uint32,payload []byte)[]byte{
 t:=tcpTest(seq,payload)
 binary.BigEndian.PutUint16(t[2:4],1444)
 return testPacket(6,t,false,[4]byte{192,168,137,115})
}
func TestEvidenceClassifierDoesNotGuessSDKRoute(t *testing.T){
 d:=newPacketDecoder(netip.MustParseAddr("192.168.137.115"),nil)
 d.packet(evidenceUDP(65530,65200,[]byte{0x22,0x1a,'V','P','T','N',0}))
 // Only known cloud packet signatures, not the actual SDK selection.
 if s:=d.evidence.snapshot();s.SDKRoute!="unresolved"||s.VPTNPackets!=1||s.TCPRelayHeaders!=0{t.Fatalf("Premature route classification: %+v",s)}
 var wire bytes.Buffer
 if e:=writeEvidenceFrame(&wire,11,bytes.Repeat([]byte{0x78,0x56,0x34,0x12},5));e!=nil{t.Fatal(e)}
 if e:=writeEvidenceFrame(&wire,16,[]byte{1,2,3});e!=nil{t.Fatal(e)}
 p:=wire.Bytes()
 d.packet(evidenceTCP(100,p[:3]))
 d.packet(evidenceTCP(103,p[3:12]))
 d.packet(evidenceTCP(103,p[3:12])) // retransmission
 d.packet(evidenceTCP(112,p[12:]))
 s:=d.evidence.snapshot()
 if s.TCPRelayHeaders!=2||s.VPTNPackets!=1||s.SDKRoute!="unresolved"||s.TransportEvidence!="Cloud discovery and TCP/1444 relay framing observed"{
  t.Fatalf("Cloud evidence mismatch: %+v",s)
 }
 // Wrong camera must never contribute evidence.
 tBad:=testPacket(17,evidenceUDPBody(65530,65200,[]byte{0,'V','P','T','N',0}),false,[4]byte{192,168,137,116})
 d.packet(tBad)
 if after:=d.evidence.snapshot();after.VPTNPackets!=1{t.Fatal("wrong camera counted")}
}
func writeEvidenceFrame(b *bytes.Buffer,kind uint16,p []byte)error{
 h:=make([]byte,8)
 copy(h,[]byte{0x78,0x56,0x34,0x12})
 binary.LittleEndian.PutUint16(h[4:6],kind)
 binary.LittleEndian.PutUint16(h[6:8],uint16(len(p)))
 if _,e:=b.Write(h);e!=nil{return e}
 _,e:=b.Write(p);return e
}
func evidenceUDPBody(sp,dp uint16,payload []byte)[]byte{
 t:=make([]byte,8+len(payload))
 binary.BigEndian.PutUint16(t[:2],sp)
 binary.BigEndian.PutUint16(t[2:4],dp)
 binary.BigEndian.PutUint16(t[4:6],uint16(len(t)))
 copy(t[8:],payload)
 return t
}
func TestEvidenceLANAndConcurrentSnapshot(t *testing.T){
 e:=newProtocolEvidence()
 lan:=make([]byte,24)
 binary.BigEndian.PutUint16(lan[:2],0xf141)
 binary.BigEndian.PutUint16(lan[2:4],20)
 p:=evidenceUDP(32108,55000,lan)
 ip:=p[14:]
 e.observeIPv4(ip)
 var wg sync.WaitGroup
 for i:=0;i<4;i++{
  wg.Add(1)
  go func(){defer wg.Done();for j:=0;j<100;j++{_ = e.snapshot()}}()
 }
 wg.Wait()
 s:=e.snapshot()
 if s.ILnkLANReplies!=1||s.SDKRoute!="unresolved"{t.Fatalf("LAN response falsely authenticated: %+v",s)}
}
