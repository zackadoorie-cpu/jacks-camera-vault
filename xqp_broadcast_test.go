package main

import("net";"testing")
func TestXQPBroadcastOnLocalInterface(t *testing.T){
 ifaces,err:=net.Interfaces();if err!=nil{t.Skip(err)}
 for _,iface:=range ifaces{
  if iface.Flags&net.FlagUp==0||iface.Flags&net.FlagLoopback!=0{continue}
  addrs,_:=iface.Addrs()
  for _,a:=range addrs{
   subnet,ok:=a.(*net.IPNet);if !ok||subnet.IP.To4()==nil||len(subnet.Mask)!=4{continue}
   ones,bits:=subnet.Mask.Size();if bits!=32||ones>29{continue}
   local:=subnet.IP.To4()
   other:=append(net.IP(nil),local...);other[3]^=1
   if !subnet.Contains(other)||other.Equal(local){continue}
   bind,broadcast,e:=xqpFindLANInterface(other)
   if e!=nil{t.Fatal(e)}
   if !bind.Equal(local)||!subnet.Contains(broadcast){t.Fatalf("selected wrong interface: %v %v",bind,broadcast)}
   if _,_,e=xqpFindLANInterface(net.IPv4(8,8,8,8));e==nil{t.Fatal("public IP accepted")}
   return
  }
 }
 t.Skip("No suitable nonloopback local interface for directed broadcast integration test")
}
func TestUDPBroadcastSocket(t *testing.T){
 conn,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4zero});if e!=nil{t.Skip(e)}
 defer conn.Close()
 if e=enableUDPBroadcast(conn);e!=nil{t.Fatal(e)}
}
