package main

import (
    "bytes"
    "encoding/binary"
    "sync"
)

// A passive, bounded signature observer for an already-authorized camera
// capture. It retains only counters and at most eight bytes of transient TCP
// framing per flow. It never stores addresses, payloads, IDs or credentials in
// a report, and it never contacts the camera or the cloud.
type protocolEvidence struct {
    mu sync.Mutex
    stats protocolSnapshot
    flows map[[8]byte]*relaySignatureFlow
}
type protocolSnapshot struct {
    CameraPackets uint64 `json:"cameraPackets"`
    VPTNPackets uint64 `json:"vptnPackets"`
    TCPRelayHeaders uint64 `json:"tcpRelayHeaders"`
    ILnkLANReplies uint64 `json:"iLnkLANReplies"`
    OriginalVideoActive bool `json:"originalVideoActive"`
    TransportEvidence string `json:"transportEvidence"`
    SDKRoute string `json:"sdkRoute"`
    Explanation string `json:"explanation"`
}
type relaySignatureFlow struct {
    next uint32
    initialized bool
    header [8]byte
    have int
    bodyLeft int
}
func newProtocolEvidence()*protocolEvidence {
    return &protocolEvidence{flows:make(map[[8]byte]*relaySignatureFlow)}
}
func(e *protocolEvidence)snapshot()protocolSnapshot{
    e.mu.Lock()
    s:=e.stats
    e.mu.Unlock()
    s.SDKRoute="unresolved"
    switch {
    case s.TCPRelayHeaders>0&&s.VPTNPackets>0:
        s.TransportEvidence="Cloud discovery and TCP/1444 relay framing observed"
    case s.TCPRelayHeaders>0:
        s.TransportEvidence="TCP/1444 relay framing observed"
    case s.VPTNPackets>0:
        s.TransportEvidence="VPTN cloud UDP signaling observed"
    case s.ILnkLANReplies>0:
        s.TransportEvidence="Legacy iLnk LAN reply observed (authentication unverified)"
    default:
        s.TransportEvidence="No matching camera protocol signatures observed yet"
    }
    s.Explanation="This is passive transport evidence, not authentication or proof of the SDK engine. The Vue990 internal SDK ID(s), not the public VUID, determine whether it selects CS2, XQP2P, HLP2P or VEEPAI."
    return s
}
func(e *protocolEvidence)observeIPv4(ip []byte){
    if len(ip)<20||ip[0]>>4!=4{return}
    ihl:=int(ip[0]&15)*4
    n:=int(binary.BigEndian.Uint16(ip[2:4]))
    if ihl<20||ihl>len(ip)||n<ihl||n>len(ip){return}
    if binary.BigEndian.Uint16(ip[6:8])&0x3fff!=0{return}
    if ip[9]!=6&&ip[9]!=17{return}
    t:=ip[ihl:n]
    e.mu.Lock()
    defer e.mu.Unlock()
    e.stats.CameraPackets++
    if ip[9]==17{
        if len(t)<8{return}
        size:=int(binary.BigEndian.Uint16(t[4:6]))
        if size<8||size>len(t){return}
        sp,dp:=binary.BigEndian.Uint16(t[:2]),binary.BigEndian.Uint16(t[2:4])
        p:=t[8:size]
        if sp==65200||dp==65200||sp==65530||dp==65530{
            if len(p)>=6&&(bytes.Equal(p[1:5],[]byte("VPTN"))||bytes.Equal(p[2:6],[]byte("VPTN"))){
                e.stats.VPTNPackets++
            }
        }
        if (sp==32108||dp==32108)&&len(p)>=24&&binary.BigEndian.Uint16(p[:2])==0xf141&&binary.BigEndian.Uint16(p[2:4])==20{
            e.stats.ILnkLANReplies++
        }
        return
    }
    if len(t)<20{return}
    sp,dp:=binary.BigEndian.Uint16(t[:2]),binary.BigEndian.Uint16(t[2:4])
    if sp!=1444&&dp!=1444{return}
    th:=int(t[12]>>4)*4
    if th<20||th>len(t){return}
    var key [8]byte
    copy(key[:4],ip[16:20])
    copy(key[4:],t[:4])
    f:=e.flows[key]
    if f==nil{
        if len(e.flows)>=32 {e.flows=make(map[[8]byte]*relaySignatureFlow)}
        f=&relaySignatureFlow{}
        e.flows[key]=f
    }
    flags:=t[13]
    if flags&0x02!=0 { // SYN means a new TCP byte stream
        f.initialized=false
        f.have=0
        f.bodyLeft=0
    }
    seq:=binary.BigEndian.Uint32(t[4:8])
    if flags&0x02!=0 {seq++}
    payload:=t[th:]
    if len(payload)==0{return}
    if !f.initialized{
        f.initialized=true
        f.next=seq
    }
    delta:=int32(seq-f.next)
    if delta>0{
        f.have=0
        f.bodyLeft=0
    }else if delta<0{
        overlap:=int64(-delta)
        if overlap>=int64(len(payload)){return}
        payload=payload[int(overlap):]
        seq+=uint32(overlap)
    }
    f.next=seq+uint32(len(payload))
    for len(payload)>0{
        if f.bodyLeft>0{
            skip:=len(payload)
            if skip>f.bodyLeft{skip=f.bodyLeft}
            f.bodyLeft-=skip
            payload=payload[skip:]
            continue
        }
        f.header[f.have]=payload[0]
        f.have++
        payload=payload[1:]
        if f.have<8{continue}
        if !bytes.Equal(f.header[:4],[]byte{0x78,0x56,0x34,0x12})||int(binary.LittleEndian.Uint16(f.header[6:8]))>32768{
            copy(f.header[:7],f.header[1:8])
            f.have=7
            continue
        }
        e.stats.TCPRelayHeaders++
        f.bodyLeft=int(binary.LittleEndian.Uint16(f.header[6:8]))
        f.have=0
    }
}
