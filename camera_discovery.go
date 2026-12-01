package main

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "net"
 "net/netip"
 "os"
 "os/exec"
 "path/filepath"
 "runtime"
 "strings"
 "time"
)

// Discovery identifies explicitly enrolled cameras, not arbitrary LAN clients.
// A neighbor address is only a location hint, not proof of identity or authorization.
type cameraIdentity struct {
 Name string
 MAC string
}
type cameraLocation struct {
 Name string
 MAC string
 IP netip.Addr
 State string
}
type neighborEntry struct {
 IPAddress string
 LinkLayerAddress string
 State string
}
func normalizeCameraMAC(s string) (string,error) {
 a,e:=net.ParseMAC(strings.TrimSpace(s))
 if e!=nil||len(a)!=6||a[0]&1!=0 {return "",errors.New("Expected a unicast six-byte MAC address")}
 zero:=true
 for _,b:=range a {if b!=0 {zero=false}}
 if zero{return "",errors.New("Invalid zero MAC address")}
 return a.String(),nil
}
func resolveCameraLocations(raw []byte, prefix netip.Prefix, own netip.Addr, cameras []cameraIdentity) ([]cameraLocation,error) {
 if !prefix.IsValid()||!prefix.Addr().Is4()||!prefix.Addr().IsPrivate()||!prefix.Contains(own) {return nil,errors.New("Invalid private network")}
 if len(raw)>1<<20||len(cameras)>32{return nil,errors.New("Discovery input too large")}
 var entries []neighborEntry
 if e:=json.Unmarshal(raw,&entries);e!=nil{return nil,errors.New("Invalid Windows neighbor data")}
 out:=make([]cameraLocation,0,len(cameras))
 seen:=make(map[string]bool)
 for _,cam:=range cameras{
  mac,e:=normalizeCameraMAC(cam.MAC);if e!=nil{return nil,e};if seen[mac]{return nil,errors.New("Duplicate enrolled camera")};seen[mac]=true
  var found *cameraLocation
  for _,entry:=range entries {
   m,e:=normalizeCameraMAC(entry.LinkLayerAddress);if e!=nil||m!=mac{continue}
   ip,e:=netip.ParseAddr(entry.IPAddress);if e!=nil||!ip.Is4()||!ip.IsPrivate()||ip==own||!prefix.Contains(ip){continue}
   state:=strings.ToLower(entry.State)
   switch state{case "reachable","stale","delay","probe","permanent":default:continue}
   if found!=nil&&found.IP!=ip{return nil,fmt.Errorf("Ambiguous address for enrolled camera %q",cam.Name)}
   found=&cameraLocation{Name:cam.Name,MAC:mac,IP:ip,State:state}
  }
  if found!=nil{out=append(out,*found)}
 }
 return out,nil
}
func hotspotNetwork() (int,netip.Prefix,netip.Addr,error) {
 ifaces,e:=net.Interfaces();if e!=nil{return 0,netip.Prefix{},netip.Addr{},e}
 target:=netip.MustParseAddr("192.168.137.1")
 for _,iface:=range ifaces {
  if iface.Flags&net.FlagUp==0{continue}
  addrs,_:=iface.Addrs()
  for _,addr:=range addrs {
   p,e:=netip.ParsePrefix(addr.String());if e==nil&&p.Addr()==target{return iface.Index,p.Masked(),target,nil}
  }
 }
 return 0,netip.Prefix{},netip.Addr{},errors.New("Windows mobile hotspot is not running")
}
func discoverEnrolledCameras(ctx context.Context,cameras []cameraIdentity)([]cameraLocation,error){
 if runtime.GOOS!="windows"{return nil,errors.New("Windows neighbor discovery is available only on Windows")}
 if len(cameras)==0||len(cameras)>32{return nil,errors.New("Enroll at least one camera by its MAC address")}
 idx,prefix,own,e:=hotspotNetwork();if e!=nil{return nil,e}
 ctx,cancel:=context.WithTimeout(ctx,8*time.Second);defer cancel()
 root:=os.Getenv("SystemRoot");if root==""{return nil,errors.New("SystemRoot not set")}
 ps:=filepath.Join(root,"System32","WindowsPowerShell","v1.0","powershell.exe")
 // Interface index is obtained from the OS, never interpolated from user input.
 script:=fmt.Sprintf("$ErrorActionPreference='Stop'; $n=@(Get-NetNeighbor -InterfaceIndex %d -AddressFamily IPv4 | ForEach-Object { [pscustomobject]@{ IPAddress=$_.IPAddress; LinkLayerAddress=$_.LinkLayerAddress; State=$_.State.ToString() } }); ConvertTo-Json -InputObject $n -Compress",idx)
 cmd:=exec.CommandContext(ctx,ps,"-NoLogo","-NoProfile","-NonInteractive","-Command",script);hide(cmd)
 data,e:=cmd.Output();if e!=nil{return nil,errors.New("Could not read hotspot neighbor table")}
 return resolveCameraLocations(data,prefix,own,cameras)
}
