package main

import (
 "bytes"
 "encoding/binary"
 "errors"
 "fmt"
 "image/jpeg"
 "io"
 "net/netip"
)
const maxPacketJPEG = 2 << 20
const maxPacketFlows = 16
type packetFlow struct { next uint32; started bool; data []byte }
type packetKey struct { dst netip.Addr; srcPort, dstPort uint16 }
type udpKey struct { flow packetKey; frame uint32 }
type udpFrame struct { parts [][]byte; size, received int }
type packetDecoder struct { source netip.Addr; flows map[packetKey]*packetFlow; udp map[udpKey]*udpFrame; frames int; emit func([]byte); evidence *protocolEvidence }
func newPacketDecoder(source netip.Addr, emit func([]byte)) *packetDecoder { return &packetDecoder{source:source,flows:make(map[packetKey]*packetFlow),udp:make(map[udpKey]*udpFrame),emit:emit,evidence:newProtocolEvidence()} }
func (d *packetDecoder) packet(p []byte) {
 if len(p)<14{return}; off:=14; kind:=binary.BigEndian.Uint16(p[12:14]); for kind==0x8100||kind==0x88a8 {if len(p)<off+4{return};kind=binary.BigEndian.Uint16(p[off+2:off+4]);off+=4};if kind!=0x0800||len(p)<off+20{return}
 ip:=p[off:];hl:=int(ip[0]&15)*4;total:=int(binary.BigEndian.Uint16(ip[2:4]));if ip[0]>>4!=4||hl<20||total<hl+8||total>len(ip)||(ip[9]!=6&&ip[9]!=17)||binary.BigEndian.Uint16(ip[6:8])&0x3fff!=0{return};if netip.AddrFrom4([4]byte(ip[12:16]))!=d.source{return}
 if d.evidence!=nil {d.evidence.observeIPv4(ip[:total])}
 tcp:=ip[hl:total];if ip[9]==17 {d.datagram(ip,tcp);return};if len(tcp)<20{return};th:=int(tcp[12]>>4)*4;if th<20||th>len(tcp){return};k:=packetKey{netip.AddrFrom4([4]byte(ip[16:20])),binary.BigEndian.Uint16(tcp[:2]),binary.BigEndian.Uint16(tcp[2:4])};flags:=tcp[13];payload:=tcp[th:];seq:=binary.BigEndian.Uint32(tcp[4:8]);if flags&2!=0 {delete(d.flows,k);seq++};if len(payload)>0 {f:=d.flows[k];if f==nil {if len(d.flows)>=maxPacketFlows {for old:=range d.flows{delete(d.flows,old);break}};f=&packetFlow{};d.flows[k]=f};if f.started {diff:=int32(seq-f.next);if diff>0 {f.data=nil} else if diff<0 {overlap:=uint32(-int64(diff));if overlap>=uint32(len(payload)){return};payload=payload[overlap:];seq+=overlap}};f.started=true;f.next=seq+uint32(len(payload));d.feed(f,payload)};if flags&5!=0{delete(d.flows,k)}
}
func(d *packetDecoder) feed(f *packetFlow,p []byte){
 if len(p)>maxPacketJPEG{return};if len(f.data)+len(p)>maxPacketJPEG{f.data=nil};f.data=append(f.data,p...)
 for {start:=bytes.Index(f.data,[]byte{0xff,0xd8,0xff});if start<0 {if len(f.data)>2{f.data=append([]byte(nil),f.data[len(f.data)-2:]...)};return};f.data=f.data[start:];end:=bytes.Index(f.data[3:],[]byte{0xff,0xd9});if end<0{return};end+=5;candidate:=f.data[:end];f.data=f.data[end:];cfg,e:=jpeg.DecodeConfig(bytes.NewReader(candidate));if e!=nil||cfg.Width<1||cfg.Height<1||cfg.Width>4096||cfg.Height>4096||int64(cfg.Width)*int64(cfg.Height)>16777216{continue};if _,e=jpeg.Decode(bytes.NewReader(candidate));e!=nil{continue};d.frames++;if d.emit!=nil{d.emit(append([]byte(nil),candidate...))}}
}
func(d *packetDecoder) datagram(ip,p []byte){
 if len(p)<23{return};n:=int(binary.BigEndian.Uint16(p[4:6]));if n<23||n>len(p){return};data:=p[8:n];if data[0]!=9||data[1]!=13||data[4]!=1||int(binary.BigEndian.Uint16(data[8:10]))!=len(data)-6{return};idx:=int(binary.BigEndian.Uint16(data[10:12]));total:=int(binary.BigEndian.Uint16(data[12:14]));if total<1||total>256||idx>=total{return};k:=udpKey{packetKey{netip.AddrFrom4([4]byte(ip[16:20])),binary.BigEndian.Uint16(p[:2]),binary.BigEndian.Uint16(p[2:4])},uint32(data[5])<<16|uint32(data[6])<<8|uint32(data[7])};f:=d.udp[k];if f==nil {if len(d.udp)>=32 {for old:=range d.udp {delete(d.udp,old);break}};f=&udpFrame{parts:make([][]byte,total)};d.udp[k]=f};if len(f.parts)!=total||f.parts[idx]!=nil{return};payload:=data[14:];if idx==0 {payload=data[15:]};if len(payload)==0||f.size+len(payload)>maxPacketJPEG{delete(d.udp,k);return};f.parts[idx]=append([]byte(nil),payload...);f.size+=len(payload);f.received++;if f.received!=total{return};delete(d.udp,k);buf:=make([]byte,0,f.size);for _,part:=range f.parts{buf=append(buf,part...)};if len(buf)<3||!bytes.HasPrefix(buf,[]byte{255,216,255}){return};d.feed(&packetFlow{},buf)
}
func decodePacketCapture(r io.Reader, d *packetDecoder) error {
 var h [24]byte;if _,e:=io.ReadFull(r,h[:]);e!=nil{return e};var order binary.ByteOrder;switch string(h[:4]){case "\xd4\xc3\xb2\xa1","\x4d\x3c\xb2\xa1":order=binary.LittleEndian;case "\xa1\xb2\xc3\xd4","\xa1\xb2\x3c\x4d":order=binary.BigEndian;default:return errors.New("Unsupported capture format (expected classic pcap)")};if order.Uint16(h[4:6])!=2||order.Uint32(h[20:24])&0xffff!=1{return errors.New("Capture interface is not Ethernet")};var ph [16]byte
 for {_,e:=io.ReadFull(r,ph[:]);if e==io.EOF{return nil};if e!=nil{return e};n:=order.Uint32(ph[8:12]);if n>1<<20||n>order.Uint32(ph[12:16]){return fmt.Errorf("Invalid packet size: %d",n)};p:=make([]byte,n);if _,e=io.ReadFull(r,p);e!=nil{return e};d.packet(p)}
}
