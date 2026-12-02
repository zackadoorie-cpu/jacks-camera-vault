package main
import("archive/zip";"bytes";"debug/elf";"strings";"testing")
func TestVueAPKStaticSignalsNoIdentifiers(t *testing.T){
 var out bytes.Buffer
 w:=zip.NewWriter(&out)
 entries:=map[string]string{
  "lib/arm64-v8a/libOKSMARTPPCS.so":"PPCS_ConnectByServer HLP2P_ConnectByServer client_create client_setvuid --PRIVATEDEVICE123456789",
  "lib/arm64-v8a/libapp.so":"app_vuid_client vuid.eye4.cn ABCD-SECRETCAMERA-ID-XY",
  "classes.dex":"com/vstarcam/JNIApi clientSetVuid PRIVATEPASSWORD",
 }
 for name,value:=range entries{
  f,err:=w.Create(name);if err!=nil{t.Fatal(err)}
  if _,err=f.Write([]byte(value));err!=nil{t.Fatal(err)}
 }
 if err:=w.Close();err!=nil{t.Fatal(err)}
 var report vueAPKIntel
 if err:=scanVueZip(bytes.NewReader(out.Bytes()),int64(out.Len()),&report);err!=nil{t.Fatal(err)}
 report.normalize()
 if report.APKParts!=1||report.ActualSDKRoute!="unresolved"{t.Fatalf("Wrong classification: %+v",report)}
 if len(report.Libraries)!=2||len(report.StaticMarkers)<4{t.Fatalf("Missing routing markers: %+v",report)}
 if len(report.LibraryABIs)!=2{t.Fatalf("Missing safe ABI reporting: %+v",report)}
 for _,abi:=range report.LibraryABIs{
  if !strings.Contains(abi,"arm64-v8a")||strings.Contains(abi,"PRIVATE")||strings.Contains(abi,"PASSWORD"){t.Fatalf("Wrong or private ABI entry: %q",abi)}
 }
 raw:=strings.Join(append(append([]string{},report.StaticMarkers...),report.ExportedFunctions...)," ")
 if strings.Contains(raw,"PRIVATE")||strings.Contains(raw,"SECRETCAMERA")||strings.Contains(raw,"PASSWORD"){t.Fatal("Leaks private values")}
}
func TestVuePMPathsValidation(t *testing.T){
 got,err:=parseVuePMPaths("not installed\npackage:/data/app/a/base.apk\npackage:/data/app/a/split_config.arm64_v8a.apk\npackage:/tmp/rogue.apk\npackage:../../../../evil.apk\npackage:/data/app/a/bad;echo.apk")
 if err!=nil||len(got)!=2{t.Fatalf("bad parse: %v %v",got,err)}
 if _,err=parseVuePMPaths("No packages\n");err==nil{t.Fatal("missing Vue990 should be an error")}
}


func TestVueELFDefinedVersusImportedSDKSymbols(t *testing.T){
 var report vueAPKIntel
 recordVueSDKSymbol(&report,"libOKSMARTPPCS.so",elf.Symbol{Name:"PPCS_ConnectByServer",Section:elf.SHN_UNDEF})
 recordVueSDKSymbol(&report,"libOKSMARTPPCS.so",elf.Symbol{Name:"HLP2P_ConnectByServer",Section:elf.SectionIndex(1)})
 recordVueSDKSymbol(&report,"libobject_jni.so",elf.Symbol{Name:"client_create",Section:elf.SectionIndex(1)})
 recordVueSDKSymbol(&report,"libunknown.so",elf.Symbol{Name:"XQP2P_ConnectByServer",Section:elf.SectionIndex(1)})
 recordVueSDKSymbol(&report,"libOKSMARTPPCS.so",elf.Symbol{Name:"SECRET-camera-uid",Section:elf.SectionIndex(1)})
 report.normalize()
 if len(report.ImportedSDKSymbols)!=1||report.ImportedSDKSymbols[0]!="libOKSMARTPPCS.so: PPCS_ConnectByServer" {
  t.Fatalf("Undefined symbols must only appear as imports: %+v",report)
 }
 if len(report.DefinedSDKSymbols)!=2||len(report.ExportedFunctions)!=2{
  t.Fatalf("Only SDK definitions should count as exports: %+v",report)
 }
 joined:=strings.Join(append(report.DefinedSDKSymbols,report.ImportedSDKSymbols...),",")
 if strings.Contains(joined,"SECRET")||strings.Contains(joined,"libunknown"){
  t.Fatalf("Unsafe ELF entries must never reach result: %q",joined)
 }
}
