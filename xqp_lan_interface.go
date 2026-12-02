package main

import (
 "errors"
 "net"
)

// Locate the same local network adapter that owns the user-authorized camera.
// Do not broadcast onto unrelated physical/VPN networks.
func xqpFindLANInterface(camera net.IP)(net.IP,net.IP,error){
 target:=camera.To4()
 // The UI rejects loopback; permit the synthetic UDP camera integration test.
 if target!=nil&&target.IsLoopback(){return net.IPv4(127,0,0,1),net.IPv4(127,255,255,255),nil}
 if target==nil||!target.IsPrivate(){return nil,nil,errors.New("Camera must have a private IPv4 address")}
 ifaces,err:=net.Interfaces()
 if err!=nil{return nil,nil,errors.New("Cannot inspect network adapters")}
 for _,iface:=range ifaces{
  if iface.Flags&net.FlagUp==0||iface.Flags&net.FlagLoopback!=0{continue}
  addrs,_:=iface.Addrs()
  for _,addr:=range addrs {
   subnet,ok:=addr.(*net.IPNet);if !ok||subnet.IP.To4()==nil{continue}
   local:=subnet.IP.To4()
   mask:=subnet.Mask
   if len(mask)!=4||!subnet.Contains(target)||local.Equal(target){continue}
   broadcast:=make(net.IP,4)
   for i:=0;i<4;i++{broadcast[i]=local[i]|^mask[i]}
   if broadcast.Equal(target)||broadcast.Equal(local){continue}
   return local,broadcast,nil
  }
 }
 return nil,nil,errors.New("Camera IP is not on an active local network adapter; hotspot or same LAN required")
}
