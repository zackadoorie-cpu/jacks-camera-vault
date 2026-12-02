package main

import (
    "bytes"
    "encoding/binary"
    "errors"
    "flag"
    "fmt"
    "io"
    "net/netip"
    "os"
    "sort"
)

var magic = []byte{0x78,0x56,0x34,0x12}
const maxBlock = 4<<20
const maxControl = 32768

// ControlFrame is the 8-byte length-prefixed framing seen on the camera's
// TCP/1444 connection. It is NOT an authenticated connection or media protocol.
type ControlFrame struct {
    Kind uint16
    Body []byte
}
func readControl(r io.Reader) (ControlFrame,error) {
    var h [8]byte
    if _,err:=io.ReadFull(r,h[:]);err!=nil{return ControlFrame{},err}
    if !bytes.Equal(h[:4],magic) {return ControlFrame{},errors.New("unexpected TCP relay magic")}
    n:=int(binary.LittleEndian.Uint16(h[6:]))
    if n>maxControl {return ControlFrame{},errors.New("control frame exceeds limit")}
    body:=make([]byte,n)
    if _,err:=io.ReadFull(r,body);err!=nil{return ControlFrame{},err}
    return ControlFrame{Kind:binary.LittleEndian.Uint16(h[4:]),Body:body},nil
}
func writeControl(w io.Writer,f ControlFrame)error{
    if len(f.Body)>maxControl||len(f.Body)>65535{return errors.New("control frame exceeds limit")}
    var header [8]byte
    copy(header[:4],magic)
    binary.LittleEndian.PutUint16(header[4:6],f.Kind)
    binary.LittleEndian.PutUint16(header[6:8],uint16(len(f.Body)))
    if _,err:=w.Write(header[:]);err!=nil{return err}
    _,err:=w.Write(f.Body);return err
}

// Stats never stores raw packets, addresses, device identifiers, credentials,
// authentication tokens, or video. It can be shared without a capture file.
type Stats struct {
    Packets int
    CameraPackets int
    DiscoveryVPTN int
    ControlHeaders int
    VideoFragments int
    ControlKinds map[uint16]int
}
func vptn(payload []byte)bool{
    return len(payload)>=6 && (bytes.Equal(payload[1:5],[]byte("VPTN"))||bytes.Equal(payload[2:6],[]byte("VPTN")))
}
func scanEthernet(s *Stats,p []byte,camera netip.Addr){
    if len(p)<14{return}
    typ:=binary.BigEndian.Uint16(p[12:14]);off:=14
    for typ==0x8100||typ==0x88a8 {
        if len(p)<off+4{return}
        typ=binary.BigEndian.Uint16(p[off+2:off+4]);off+=4
    }
    if typ!=0x0800||len(p)<off+20{return}
    ip:=p[off:]
    hdr:=int(ip[0]&15)*4
    if ip[0]>>4!=4||hdr<20||len(ip)<hdr{return}
    length:=int(binary.BigEndian.Uint16(ip[2:4]))
    if length<hdr||length>len(ip)||binary.BigEndian.Uint16(ip[6:8])&0x3fff!=0{return}
    src:=netip.AddrFrom4([4]byte{ip[12],ip[13],ip[14],ip[15]})
    dst:=netip.AddrFrom4([4]byte{ip[16],ip[17],ip[18],ip[19]})
    if src!=camera&&dst!=camera{return}
    s.CameraPackets++
    transport:=ip[hdr:length]
    if ip[9]==17 {
        if len(transport)<8{return}
        sp:=binary.BigEndian.Uint16(transport[0:2])
        dp:=binary.BigEndian.Uint16(transport[2:4])
        size:=int(binary.BigEndian.Uint16(transport[4:6]))
        if size<8||size>len(transport){return}
        payload:=transport[8:size]
        if (sp==65530||dp==65530||sp==65200||dp==65200)&&vptn(payload){s.DiscoveryVPTN++}
        if len(payload)>14 && payload[0]==9 && payload[1]==13 {s.VideoFragments++}
    }
}

// auditPCAPNG is read-only. It handles Ethernet enhanced-packet blocks from
// Wireshark captures; no capture contents are copied into the repository.
func auditPCAPNG(r io.Reader,camera netip.Addr)(Stats,error){
    s:=Stats{ControlKinds:map[uint16]int{}}
    relays:=newRelayStreamAudit()
    if !camera.Is4() {return s,errors.New("camera must be IPv4")}
    var order binary.ByteOrder = binary.LittleEndian
    seenSection:=false
    links:=[]uint16{}
    for{
        var bh [8]byte
        _,err:=io.ReadFull(r,bh[:])
        if err==io.EOF {break}
        if err!=nil{return s,err}
        if bytes.Equal(bh[:4],[]byte{0x0a,0x0d,0x0d,0x0a}) {
            // Section headers have a fixed byte pattern, detect endianness by BOM.
            raw:=make([]byte,4)
            if _,err:=io.ReadFull(r,raw);err!=nil{return s,err}
            switch {
            case bytes.Equal(raw,[]byte{0x4d,0x3c,0x2b,0x1a}):order=binary.LittleEndian
            case bytes.Equal(raw,[]byte{0x1a,0x2b,0x3c,0x4d}):order=binary.BigEndian
            default:return s,errors.New("invalid pcapng byte order")
            }
            n:=int(order.Uint32(bh[4:8]))
            if n<28||n>maxBlock{return s,errors.New("invalid section size")}
            if _,err=io.CopyN(io.Discard,r,int64(n-12));err!=nil{return s,err}
            seenSection=true
            links=nil
            continue
        }
        if !seenSection{return s,errors.New("expected pcapng section")}
        typ:=order.Uint32(bh[:4]);n:=int(order.Uint32(bh[4:8]))
        if n<12||n>maxBlock{return s,errors.New("invalid pcapng block size")}
        body:=make([]byte,n-8)
        if _,err:=io.ReadFull(r,body);err!=nil{return s,err}
        if order.Uint32(body[len(body)-4:])!=uint32(n){return s,errors.New("invalid pcapng trailer")}
        switch typ{
        case 1:
            if len(body)<12{return s,errors.New("invalid interface block")}
            links=append(links,order.Uint16(body[:2]))
        case 6:
            if len(body)<24{return s,errors.New("invalid enhanced packet block")}
            iface:=int(order.Uint32(body[:4]))
            cap:=int(order.Uint32(body[12:16]))
            if iface<0||iface>=len(links)||cap<0||cap>len(body)-24{continue}
            s.Packets++
            if links[iface]==1{
                p:=body[20:20+cap]
                scanEthernet(&s,p,camera)
                relays.consumePacket(&s,p,camera)
            }
        }
    }
    if !seenSection{return s,errors.New("empty capture")}
    return s,nil
}

func main(){
    ipFlag:=flag.String("camera-ip","","IPv4 address of your camera in an existing capture")
    capture:=flag.String("capture","","local, authorized pcapng file")
    flag.Parse()
    if *capture==""||*ipFlag=="" {fmt.Fprintln(os.Stderr,"Usage: x5-protocol-audit -camera-ip 192.168.x.x -capture private.pcapng");os.Exit(2)}
    addr,err:=netip.ParseAddr(*ipFlag);if err!=nil||!addr.Is4(){fmt.Fprintln(os.Stderr,"Invalid IPv4 camera address");os.Exit(2)}
    f,err:=os.Open(*capture);if err!=nil{fmt.Fprintln(os.Stderr,"Could not open capture:",err);os.Exit(1)}
    defer f.Close()
    stats,err:=auditPCAPNG(f,addr);if err!=nil{fmt.Fprintln(os.Stderr,"Could not analyze capture:",err);os.Exit(1)}
    fmt.Printf("Captured packets: %d\nCamera packets: %d\nVPTN discovery packets: %d\nTCP/1444 relay headers: %d\nUDP video-fragment candidates: %d\n",stats.Packets,stats.CameraPackets,stats.DiscoveryVPTN,stats.ControlHeaders,stats.VideoFragments)
    kinds:=make([]int,0,len(stats.ControlKinds));for kind:=range stats.ControlKinds{kinds=append(kinds,int(kind))};sort.Ints(kinds)
    for _,kind:=range kinds{fmt.Printf("  Relay opcode 0x%04x: %d headers\n",kind,stats.ControlKinds[uint16(kind)])}
    if stats.DiscoveryVPTN>0&&stats.ControlHeaders>0{fmt.Println("Finding: cloud control signatures (VPTN and TCP/1444) present; SDK protocol family remains unverified.")}
    if stats.CameraPackets==0{fmt.Println("Finding: no traffic matched that IP. Verify the capture network adapter and camera address.")}
    fmt.Println("TCP relay counts reconstruct split headers and deduplicate retransmissions; capture gaps can cause undercounting.")
    fmt.Println("Offline only. This does not connect to a camera or reproduce authentication.")
}
