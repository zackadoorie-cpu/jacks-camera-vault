package main

import (
 "bytes"
 "context"
 "encoding/binary"
 "image"
 "image/jpeg"
 "errors"
 "net"
 "testing"
 "time"
)
func TestXQPBytes(t *testing.T){
 for _,b:=range [][]byte{[]byte("123456789abcdef"),[]byte{0,1,2,3,4,5,6},[]byte("abcd"),[]byte("abcd123")}{
  got:=append([]byte(nil),b...)
  xqpToggleRotate(got,4,false);xqpToggleRotate(got,4,true)
  if !bytes.Equal(got,b){t.Fatalf("rotate mismatch %x %x",b,got)}
 }
}
func TestXQPLoginPackets(t *testing.T){
 var ticket [4]byte
 p:=xqpDataWrite(23,0x2010,0xff00,ticket,make([]byte,160))
 if len(p)!=180||!bytes.Equal(p[:4],[]byte{0xf1,0xd0,0,0xb0})||binary.BigEndian.Uint16(p[10:12])!=0x2010 {t.Fatal("bad login envelope")}
 if binary.LittleEndian.Uint16(p[12:14])!=164{t.Fatal("bad payload length")}
 if p[4]!=0xd1||p[5]!=0||binary.BigEndian.Uint16(p[6:8])!=23{t.Fatal("bad header")}
 ack:=xqpDataAck(p)
 if len(ack)!=32||!bytes.Equal(ack[:4],[]byte{0xf1,0xd1,0,6})||binary.BigEndian.Uint16(ack[8:10])!=23{t.Fatal("bad ack")}
}
func TestXQPAssembleJPEG(t *testing.T){
 var buf bytes.Buffer
 _=jpeg.Encode(&buf,image.NewRGBA(image.Rect(0,0,32,24)),nil)
 raw:=buf.Bytes()
 a:=&xqpAssembler{}
 var got [][]byte
 emit:=func(b []byte){got=append(got,append([]byte(nil),b...))}
 mk:=func(seq uint16,b []byte)[]byte{
  pkt:=make([]byte,8+len(b));pkt[0]=0xf1;pkt[1]=0xd0;pkt[4]=0xd1;pkt[5]=1;binary.BigEndian.PutUint16(pkt[6:8],seq);copy(pkt[8:],b);return pkt
 }
 a.add(mk(1,raw[:len(raw)/2]),emit)
 a.add(mk(2,raw[len(raw)/2:]),emit)
 if len(got)!=1||!bytes.Equal(got[0],raw){t.Fatal("valid split JPEG not recovered")}
 got=nil
 a.add(mk(10,raw[:len(raw)/3]),emit)
 a.add(mk(12,raw[len(raw)/3:]),emit)
 if len(got)!=0{t.Fatal("accepted JPEG after sequence gap")}
}
func TestXQPConfig(t *testing.T){
 c:=xqpConfig{IP:"192.168.137.50",User:"owner",Password:"assigned",Authorized:true}
 if e:=c.validate();e!=nil{t.Fatal(e)}
 c.Authorized=false;if c.validate()==nil{t.Fatal("accepted unconfirmed camera")}
 c.Authorized=true;c.IP="8.8.8.8";if c.validate()==nil{t.Fatal("accepted public IP")}
 c.IP="127.0.0.1";if c.validate()==nil{t.Fatal("accepted localhost")}
}
func TestXQPUDPTransportLocal(t *testing.T) {
 // Synthetic camera, on loopback for deterministic tests. The public app
 // rejects loopback target; integration tests call connectOnce directly.
 listener,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1),Port:xqpLANPort})
 if e!=nil{t.Skipf("UDP port occupied: %v",e)}
 defer listener.Close()
 ctx,cancel:=context.WithTimeout(context.Background(),6*time.Second);defer cancel()
 s:=&xqpSource{}
 done:=make(chan error,1)
 go func(){done<-s.connectOnce(ctx,xqpConfig{IP:"127.0.0.1",User:"owner",Password:"assigned",Authorized:true})}()
 b:=make([]byte,4096)
 phase:=0
 for phase<5{
  listener.SetReadDeadline(time.Now().Add(2*time.Second))
  n,addr,e:=listener.ReadFromUDP(b)
  if e!=nil{t.Fatalf("phase %d read: %v",phase,e)}
  if n<4{continue}
  k:=binary.BigEndian.Uint16(b[:2])
  switch phase{
  case 0:
   if k!=0xf130{t.Fatalf("expected search got %04x",k)}
   resp:=make([]byte,24);resp[0]=0xf1;resp[1]=0x41;resp[3]=20;copy(resp[4:],[]byte("TEST"));listener.WriteToUDP(resp,addr);phase=1
  case 1:
   if k!=0xf142{continue}
   resp:=make([]byte,24);resp[0]=0xf1;resp[1]=0x42;resp[3]=20
   listener.WriteToUDP(resp,addr);phase=2
  case 2:
   if k!=0xf1d0{continue}
   if binary.BigEndian.Uint16(b[10:12])!=0x2010{t.Fatalf("no user login")}
   reply:=make([]byte,28);reply[0]=0xf1;reply[1]=0xd0;reply[3]=24;reply[4]=0xd1;binary.BigEndian.PutUint16(reply[8:10],0x110a);binary.BigEndian.PutUint16(reply[10:12],0x2011);copy(reply[24:28],[]byte{1,2,3,4})
   listener.WriteToUDP(reply,addr);phase=3
  case 3:
   if k==0xf1d0 && binary.BigEndian.Uint16(b[10:12])==0x1830{phase=4}
  case 4:
   if k==0xf1d0 && binary.BigEndian.Uint16(b[10:12])==0x1030{phase=5}
  }
 }
 cancel()
 select{case <-done:case <-time.After(time.Second):t.Fatal("socket did not close")}
}

func TestXQPDiscoveryTerminalNoRetry(t *testing.T){
 if shouldRetryXQP(errXQPDiscoveryUnsupported){t.Fatal("repeating unsupported LAN discovery wastes user time")}
 if !shouldRetryXQP(errors.New("temporary transport issue")){t.Fatal("temporary error should remain retryable")}
 if shouldRetryXQP(nil){t.Fatal("successful transport should not be retried")}
}
