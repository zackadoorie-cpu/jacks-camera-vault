package main
import("net/netip";"testing")
func TestResolveCameraLocations(t *testing.T){
 p:=netip.MustParsePrefix("192.168.137.0/24");own:=netip.MustParseAddr("192.168.137.1")
 data:=[]byte(`[
 {"IPAddress":"192.168.137.120","LinkLayerAddress":"02-00-00-00-00-11","State":"Reachable"},
 {"IPAddress":"192.168.137.121","LinkLayerAddress":"02-00-00-00-00-12","State":"Stale"},
 {"IPAddress":"192.168.137.205","LinkLayerAddress":"02-00-00-00-00-99","State":"Reachable"},
 {"IPAddress":"10.0.0.8","LinkLayerAddress":"02-00-00-00-00-11","State":"Reachable"},
 {"IPAddress":"192.168.137.1","LinkLayerAddress":"02-00-00-00-00-11","State":"Reachable"},
 {"IPAddress":"192.168.137.222","LinkLayerAddress":"02-00-00-00-00-11","State":"Unreachable"}]`)
 cams:=[]cameraIdentity{{"Camera 1","02:00:00:00:00:11"},{"Camera 2","02:00:00:00:00:12"},{"Offline","02:00:00:00:00:13"}}
 got,e:=resolveCameraLocations(data,p,own,cams)
 if e!=nil||len(got)!=2||got[0].IP.String()!="192.168.137.120"||got[1].IP.String()!="192.168.137.121"{t.Fatal(got,e)}
}
func TestDiscoveryRejectsAmbiguity(t *testing.T){
 p:=netip.MustParsePrefix("192.168.137.0/24");own:=netip.MustParseAddr("192.168.137.1")
 data:=[]byte(`[{"IPAddress":"192.168.137.120","LinkLayerAddress":"02-00-00-00-00-11","State":"Reachable"},{"IPAddress":"192.168.137.121","LinkLayerAddress":"02-00-00-00-00-11","State":"Stale"}]`)
 if _,e:=resolveCameraLocations(data,p,own,[]cameraIdentity{{"Camera","02:00:00:00:00:11"}});e==nil{t.Fatal("ambiguous location accepted")}
 for _,s:=range []string{"","ff:ff:ff:ff:ff:ff","00:00:00:00:00:00","01:02:03:04:05:06"}{if _,e:=normalizeCameraMAC(s);e==nil{t.Fatal("invalid MAC accepted",s)}}
 if _,e:=resolveCameraLocations([]byte("[]"),p,own,[]cameraIdentity{{"A","02:00:00:00:00:11"},{"B","02-00-00-00-00-11"}});e==nil{t.Fatal("duplicate identity accepted")}
}
