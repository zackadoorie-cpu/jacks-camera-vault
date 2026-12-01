package main

import("bytes";"encoding/binary";"strings";"testing")
func TestVendorHostProtocol(t *testing.T){
 data:=sampleJPEG(t)
 var stream bytes.Buffer
 stream.WriteByte(1);binary.Write(&stream,binary.LittleEndian,uint32(len(data)));stream.Write(data)
 stream.WriteByte(2);binary.Write(&stream,binary.LittleEndian,uint32(10));stream.WriteString("connecting")
 k,b,e:=readVendorMessage(&stream);if e!=nil||k!=1||!bytes.Equal(b,data){t.Fatal(k,e)}
 k,b,e=readVendorMessage(&stream);if e!=nil||k!=2||string(b)!="connecting"{t.Fatal(k,e)}
 stream.WriteByte(1);binary.Write(&stream,binary.LittleEndian,uint32(maxPacketJPEG+1))
 if _,_,e=readVendorMessage(&stream);e==nil{t.Fatal("oversized accepted")}
}
func TestLegacySDKFailureStatus(t *testing.T) {
 msg,ok:=vendorMessages["sdk_not_connected"]
 if !ok || !strings.Contains(msg,"did not connect") {t.Fatalf("missing accurate failure status: %q",msg)}
}
func TestVendorConfig(t *testing.T){
 c:=vendorConfig{UID:"TEST-1234",User:"camera-owner",Password:"user-supplied",Authorized:true}
 if e:=c.validate();e!=nil{t.Fatal(e)}
 c.Authorized=false;if c.validate()==nil{t.Fatal("missing authorization")}
 c.Authorized=true;c.UID="https://example.com";if c.validate()==nil{t.Fatal("bad UID")}
 c.UID="TEST-1234";c.User="bad\nuser";if c.validate()==nil{t.Fatal("bad account")}
}
