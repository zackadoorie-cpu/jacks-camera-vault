package main

// Read-only inspection of the Vue990 APK installed in LDPlayer. No device
// identifiers, arbitrary binary strings, credentials or APK bytes are
// returned to the browser or committed to the repository.
import (
 "archive/zip"
 "bytes"
 "context"
 "debug/elf"
 "errors"
 "fmt"
 "io"
 "os"
 "os/exec"
 "path"
 "sort"
 "strings"
 "time"
)
const maxVueAPKSize int64=220<<20
const maxVueEntrySize int64=48<<20

type vueAPKIntel struct{
 InstalledPackage string `json:"installedPackage"`
 APKParts int `json:"apkParts"`
 Libraries []string `json:"libraries"`
 LibraryABIs []string `json:"libraryABIs"`
 ExportedFunctions []string `json:"exportedFunctions"`
 DefinedSDKSymbols []string `json:"definedSdkSymbols"`
 ImportedSDKSymbols []string `json:"importedSdkSymbols"`
 StaticMarkers []string `json:"staticMarkers"`
 ActualSDKRoute string `json:"actualSdkRoute"`
 ConnectionOrder string `json:"connectionOrder"`
 Interpretation string `json:"interpretation"`
}
var vueExports=[]string{
 "PPCS_Initialize","PPCS_ConnectByServer","PPCS_Read","PPCS_Write","PPCS_Check","PPCS_Check_Buffer",
 "HLP2P_Initialize","HLP2P_ConnectByServer","XQP2P_Initialize","XQP2P_ConnectByServer",
 "Java_com_vstarcam_JNIApi_create","Java_com_vstarcam_JNIApi_connect","Java_com_vstarcam_JNIApi_login",
 "Java_com_vstarcam_JNIApi_clientSetVuid","client_create","client_setvuid",
}
var vueMarkers=[]string{
 "app_vuid_client","client_create","client_setvuid","clientSetVuid","vuid.eye4.cn",
 "com/vstarcam/JNIApi","com.veepai","MethodChannel","HLP2P_ConnectByServer",
 "PPCS_ConnectByServer","XQP2P_ConnectByServer","VSTF","QHSV","VSTD","ISRP",
 "VPHW","VPTK","VPGG","TEGG",
}
func uniqueVueStrings(in []string)[]string{
 sort.Strings(in)
 out:=make([]string,0,len(in))
 for _,v:=range in{if len(out)==0||out[len(out)-1]!=v{out=append(out,v)}}
 return out
}
func(r *vueAPKIntel)normalize(){
 r.Libraries=uniqueVueStrings(r.Libraries)
 r.LibraryABIs=uniqueVueStrings(r.LibraryABIs)
 r.ExportedFunctions=uniqueVueStrings(r.ExportedFunctions)
 r.DefinedSDKSymbols=uniqueVueStrings(r.DefinedSDKSymbols)
 r.ImportedSDKSymbols=uniqueVueStrings(r.ImportedSDKSymbols)
 r.StaticMarkers=uniqueVueStrings(r.StaticMarkers)
 r.ActualSDKRoute="unresolved"
 r.ConnectionOrder="VE-series reference only: create -> set VUID -> connect(126) -> login -> connect(121) -> stream; NOT verified for this X5"
 r.Interpretation="ELF definitions indicate code exposed by a native library; undefined ELF symbols are imports, not implementations. Neither proves which engine your X5 selected. Frida attachment is unsupported in this LDPlayer instance; no live camera login or traffic occurred."
}
// Only known SDK API names and known library base names are recorded.
func recordVueSDKSymbol(report *vueAPKIntel, library string, symbol elf.Symbol){
 allowedLibrary:=library=="libOKSMARTPPCS.so"||library=="libobject_jni.so"
 if !allowedLibrary{return}
 for _,allowed:=range vueExports{
  if symbol.Name!=allowed{continue}
  label:=library+": "+allowed
  if symbol.Section==elf.SHN_UNDEF{
   report.ImportedSDKSymbols=append(report.ImportedSDKSymbols,label)
  }else{
   report.DefinedSDKSymbols=append(report.DefinedSDKSymbols,label)
   report.ExportedFunctions=append(report.ExportedFunctions,allowed)
  }
  return
 }
}
func scanVueZip(reader io.ReaderAt,size int64,report *vueAPKIntel)error{
 if size<1||size>maxVueAPKSize{return errors.New("APK exceeds the safe inspection limit")}
 archive,err:=zip.NewReader(reader,size)
 if err!=nil{return errors.New("Vue990 package is not a valid APK ZIP")}
 report.APKParts++
 for _,f:=range archive.File{
  name:=path.Base(f.Name)
  candidateLib:=strings.HasPrefix(f.Name,"lib/")&&strings.HasSuffix(name,".so")
  candidateData:=strings.HasSuffix(name,".dex")||name=="libapp.so"
  if !candidateLib&&!candidateData{continue}
  if f.UncompressedSize64>uint64(maxVueEntrySize){continue}
  if candidateLib{
   switch name{
   case "libOKSMARTPPCS.so","libOKSMARTPLAY.so","libapp.so","libflutter.so","libvdp.so","libobject_jni.so":
    report.Libraries=append(report.Libraries,name)
    // APK paths such as lib/arm64-v8a/libOKSMARTPPCS.so reveal
    // native-code ABI, not device identifiers or account information.
    abi:=path.Base(path.Dir(f.Name))
    switch abi{
    case "x86","x86_64","armeabi-v7a","arm64-v8a":
     report.LibraryABIs=append(report.LibraryABIs,name+" ("+abi+")")
    }
   }
  }
  relevant:=name=="libOKSMARTPPCS.so"||name=="libapp.so"||name=="libobject_jni.so"||strings.HasSuffix(name,".dex")
  if !relevant{continue}
  rc,e:=f.Open();if e!=nil{return fmt.Errorf("Could not read APK code entry %s",name)}
  data,e:=io.ReadAll(io.LimitReader(rc,maxVueEntrySize+1))
  rc.Close()
  if e!=nil||int64(len(data))>maxVueEntrySize{return errors.New("Vue990 APK contains an oversized or unreadable code entry")}
  // Scan only an explicit allowlist of API/SDK names. Do not print raw
  // strings, cloud URLs containing account identifiers, or package bytes.
  for _,marker:=range vueMarkers{
   if bytes.Contains(data,[]byte(marker)){report.StaticMarkers=append(report.StaticMarkers,marker)}
  }
  if name=="libOKSMARTPPCS.so"||name=="libobject_jni.so"{
   ef,e:=elf.NewFile(bytes.NewReader(data));if e!=nil{continue}
   syms,e:=ef.DynamicSymbols()
   if e==nil{
    // Undefined dynamic symbols are imported APIs, NOT implementations.
    for _,sym:=range syms{recordVueSDKSymbol(report,name,sym)}
   }
   ef.Close()
  }
 }
 return nil
}
func parseVuePMPaths(output string)([]string,error){
 var paths []string
 for _,raw:=range strings.Split(output,"\n"){
  raw=strings.TrimSpace(raw)
  if !strings.HasPrefix(raw,"package:"){continue}
  p:=strings.TrimPrefix(raw,"package:")
  if !strings.HasPrefix(p,"/data/app/")&&!strings.HasPrefix(p,"/system/app/")&&!strings.HasPrefix(p,"/system/priv-app/"){continue}
  if !strings.HasSuffix(p,".apk")||strings.ContainsAny(p,"\x00\r\n;|&$'\"<> \t")||strings.ContainsRune(p,96){continue}
  paths=append(paths,p)
  if len(paths)>=16{break}
 }
 if len(paths)==0{return nil,errors.New("Vue990 is not installed in the selected LDPlayer instance")}
 sort.Strings(paths)
 return paths,nil
}
func inspectInstalledVue990(ctx context.Context,adb string)(vueAPKIntel,error){
 result:=vueAPKIntel{InstalledPackage:pkg}
 if adb==""{return result,errors.New("LDPlayer ADB was not found")}
 ctx,cancel:=context.WithTimeout(ctx,90*time.Second);defer cancel()
 query:=exec.CommandContext(ctx,adb,"-s",serial,"shell","pm","path",pkg)
 hide(query)
 output,err:=query.Output()
 if err!=nil{return result,errors.New("Cannot query Vue990 APK path through LDPlayer ADB")}
 installed,err:=parseVuePMPaths(string(output))
 if err!=nil{return result,err}
 for _,p:=range installed{
  temp,err:=os.CreateTemp("","vue990-private-inspect-*.apk")
  if err!=nil{return result,errors.New("Could not create private temporary APK buffer")}
  name:=temp.Name()
  func(){
   defer os.Remove(name)
   defer temp.Close()
   cmd:=exec.CommandContext(ctx,adb,"-s",serial,"exec-out","cat",p)
   hide(cmd)
   pipe,openErr:=cmd.StdoutPipe()
   if openErr!=nil{err=errors.New("Cannot read installed Vue990 APK");return}
   cmd.Stderr=io.Discard
   if startErr:=cmd.Start();startErr!=nil{err=errors.New("Cannot start APK inspection through ADB");return}
   n,copyErr:=io.Copy(temp,io.LimitReader(pipe,maxVueAPKSize+1))
   if n>maxVueAPKSize{_ = cmd.Process.Kill()}
   waitErr:=cmd.Wait()
   if copyErr!=nil||waitErr!=nil||n<=0||n>maxVueAPKSize{err=errors.New("Could not read installed Vue990 APK safely");return}
   if scanErr:=scanVueZip(temp,n,&result);scanErr!=nil{err=scanErr;return}
  }()
  if err!=nil{return result,err}
 }
 result.normalize()
 return result,nil
}
