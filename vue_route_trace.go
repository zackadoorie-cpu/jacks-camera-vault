package main

import (
 "context"
 "embed"
 "encoding/json"
 "errors"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "strconv"
 "strings"
 "time"
)

//go:embed vue990_route_agent.js vue990_route_driver.py
var vueRouteAssets embed.FS

// Reports only strict allowlisted native-call names and coarse SDK family
// labels. It never prints source IDs, passwords, tokens or network traffic.
type vueRouteFinding struct {
 Kind string `json:"kind"`
 Value string `json:"value"`
}
type vueRouteReport struct {
 Session string `json:"session"`
 Events []vueRouteFinding `json:"events"`
 SDKRoute string `json:"sdkRoute"`
 Interpretation string `json:"interpretation"`
}
var vueRouteAllowed=map[string]map[string]bool{
 "ready":{"hooks-installed":true},
 "primary":{"V1/PPCS candidate":true,"V2/XQP2P candidate":true,"V3/HLP2P candidate":true,"V4/VEEPAI candidate":true,"unreadable":true},
 "secondary":{"present-17-byte-ID":true},
 "call":{"client-set-vuid":true,"jni-create":true,"jni-login":true,"jni-connect-126":true,"jni-connect-121":true,"jni-connect-other":true},
 "transport":{"PPCS_ConnectByServer called":true,"HLP2P_ConnectByServer called":true,"XQP2P_ConnectByServer called":true},
 "status":{"no-usable-export":true},
}
func vueSafeTraceEvent(line string)(vueRouteFinding,bool){
 if len(line)>8192{return vueRouteFinding{},false}
 at:=strings.Index(line,"X5ROUTE:")
 if at<0{return vueRouteFinding{},false}
 text:=line[at+len("X5ROUTE:"):]
 var finding vueRouteFinding
 decoder:=json.NewDecoder(strings.NewReader(text))
 decoder.DisallowUnknownFields()
 if decoder.Decode(&finding)!=nil{return vueRouteFinding{},false}
 var extra interface{}
 if decoder.Decode(&extra)!=io.EOF{return vueRouteFinding{},false}
 if !vueRouteAllowed[finding.Kind][finding.Value]{return vueRouteFinding{},false}
 return finding,true
}
func vueTracePID(text string)(string,error){
 words:=strings.Fields(text)
 if len(words)==0{return "",errors.New("Vue990 is not running in LDPlayer; open its camera view first")}
 pid:=words[0]
 n,e:=strconv.Atoi(pid)
 if e!=nil||n<1||n>1<<24{return "",errors.New("Unable to identify Vue990's running process")}
 return pid,nil
}
// Frida installed with pip --user on Windows is usually placed in
// %APPDATA%/Python/PythonXXX/Scripts, which pip does not add to PATH.
// Discover that existing installation automatically; never install anything.
func findVueFrida() string {
 return locateVueFrida(os.Getenv("CAMERA_VAULT_FRIDA"),os.Getenv("APPDATA"),os.Getenv("LOCALAPPDATA"),exec.LookPath)
}
func locateVueFrida(override,appData,localAppData string,lookPath func(string)(string,error))string{
 validFile:=func(candidate string)bool{
  if candidate==""{return false}
  st,e:=os.Stat(candidate)
  return e==nil&&!st.IsDir()
 }
 if validFile(override){return override}
 for _,name:=range []string{"frida.exe","frida"}{
  if p,e:=lookPath(name);e==nil&&validFile(p){return p}
 }
 var roots []string
 if appData!=""{
  roots=append(roots,filepath.Join(appData,"Python","Python*","Scripts","frida.exe"))
 }
 if localAppData!=""{
  roots=append(roots,filepath.Join(localAppData,"Programs","Python","Python*","Scripts","frida.exe"))
 }
 for _,pattern:=range roots{
  matches,_:=filepath.Glob(pattern)
  for i:=len(matches)-1;i>=0;i--{
   if validFile(matches[i]){return matches[i]}
  }
 }
 return ""
}
// findVuePython prefers the 'py' launcher, which selects the user's own
// Python installation (the same one used for 'py -m pip install frida-tools').
func findVuePython() string {
 for _,name:=range []string{"py.exe","py","python.exe","python"}{
  if path,err:=exec.LookPath(name);err==nil{return path}
 }
 if local:=os.Getenv("LOCALAPPDATA");local!=""{
  files,_:=filepath.Glob(filepath.Join(local,"Programs","Python","Python*","python.exe"))
  for i:=len(files)-1;i>=0;i--{
   if st,err:=os.Stat(files[i]);err==nil&&!st.IsDir(){return files[i]}
  }
 }
 return ""
}

// The driver reports strictly enumerated status codes; never display Frida
// errors or stdout values that might contain the user's private device IDs.
func vueSafeDriverState(line string) string {
 if len(line)>128||!strings.HasPrefix(line,"X5STATE:"){return ""}
 value:=strings.TrimPrefix(line,"X5STATE:")
 switch value {
 case "device-reachable","process-attached","script-loaded",
  "python-frida-missing","device-unreachable","process-attach-failed",
  "attach-process-gone","attach-enumeration-failed",
  "attach-permission-denied","attach-timed-out",
  "attach-emulator-incompatible","attach-transport-lost",
  "attach-not-supported","attach-unknown",
  "attach-realm-native","attach-realm-emulated",
  "attach-native-unsupported","attach-both-realms-unsupported",
  "attach-emulated-permission-denied","attach-emulated-timed-out",
  "attach-emulated-failed",
  "script-load-failed","agent-script-error","bad-arguments",
  "unexpected-driver-error":
  return value
 default:
  return ""
 }
}

func vueRouteFailure(states map[string]bool) string {
 switch {
 case states["python-frida-missing"]:
  return "Frida's Python module was not found in the selected Python installation. The Windows Frida CLI can still be installed; no emulator settings were changed."
 case states["device-unreachable"]:
  return "Frida's Python API could not reach LDPlayer (emulator-5554). The server may have stopped since the last frida-ps check."
 case states["attach-process-gone"]:
  return "Vue990 restarted or its process ended between the ADB lookup and Frida attachment. Open Vue990's live view, keep it open, and retry the trace."
 case states["attach-enumeration-failed"]:
  return "Frida can reach LDPlayer, but could not verify the running Vue990 process list. This is a Frida device-enumeration issue."
 case states["attach-permission-denied"]:
  return "Frida was blocked from attaching to Vue990 by Android process-access restrictions (ptrace or SELinux policy). Root access alone does not guarantee permission; Camera Vault did not change any security settings."
 case states["attach-timed-out"]:
  return "Frida timed out attaching to Vue990. The emulator or application may be unresponsive during injection; Camera Vault did not retry or change settings."
 case states["attach-emulator-incompatible"]:
  return "Frida reported an Android native-bridge or agent-injection incompatibility while attaching. LDPlayer 14 can run translated ARM libraries; the X5 SDK route remains unresolved."
 case states["attach-transport-lost"]:
  return "The Frida connection to LDPlayer closed during Vue990 attachment. This does not establish a camera network failure."
 case states["attach-both-realms-unsupported"]:
  return "Frida rejected both native and emulated attachment modes for Vue990 in this LDPlayer instance. No native SDK calls were captured. Further retries of the same setup will not help; we need an alternate instrumentation environment or offline APK analysis."
 case states["attach-emulated-permission-denied"]:
  return "Native Frida attachment was unsupported, and the emulated fallback was blocked by Android process permissions. Camera Vault has not changed security settings."
 case states["attach-emulated-timed-out"]:
  return "Native attachment was unsupported and the emulated fallback timed out. No camera connection was attempted."
 case states["attach-emulated-failed"]:
  return "Native Frida attachment was unsupported, and the emulated fallback failed for another reason. No SDK calls were captured; avoid further retries without changing the environment."
 case states["attach-not-supported"]:
  return "Frida rejected the requested Vue990 attachment as unsupported in this emulator configuration."
 case states["attach-unknown"]:
  return "Frida reached LDPlayer but returned an unclassified attachment failure. No private exception details were collected; the failure was not caused by a missing Frida CLI."
 case states["process-attach-failed"]:
  return "Frida found LDPlayer but could not attach to the running Vue990 process. This is an attachment failure, not a missing Frida installation."
 case states["script-load-failed"]:
  return "Frida attached to Vue990 but rejected or could not load the trace script. No camera login was attempted."
 case states["agent-script-error"]:
  return "Frida attached to Vue990 but the trace agent reported a JavaScript runtime error. This is a tracer compatibility issue."
 case states["unexpected-driver-error"]:
  return "The trace driver encountered an internal error after starting; no raw application data was displayed."
 case states["bad-arguments"]:
  return "The trace driver's inputs were rejected; the camera and its credentials were not touched."
 case states["script-loaded"]:
  return "Frida attached to Vue990 and loaded the trace script, but the native SDK library or its hooks were not available during this session. Open the live view in Vue990 and try the trace again."
 case states["process-attached"]:
  return "Frida attached to Vue990, but the tracing script never reached its loaded state."
 case states["device-reachable"]:
  return "Frida reached LDPlayer, but Vue990 attachment was not confirmed."
 default:
  return "The Frida Python trace exited without a recognizable status. Camera Vault did not capture any device identifiers."
 }
}

func (b *bridge)traceVueRoute(ctx context.Context)(vueRouteReport,error){
 report:=vueRouteReport{
  Session:"not-started",
  SDKRoute:"unresolved",
  Events:[]vueRouteFinding{},
  Interpretation:"This report lists only allowlisted native-call labels. A candidate SDK family or a transport entry does not prove successful X5 login or independent video.",
 }
 if b.adb==""{return report,errors.New("LDPlayer ADB is unavailable")}
 if findVueFrida()==""{
  return report,errors.New("Frida CLI was not found in PATH or the installed Python user Scripts directories")
 }
 python:=findVuePython()
 if python==""{
  return report,errors.New("Python was not found. The native trace uses the Python installation that already has Frida 17 installed")
 }
 ctx,cancel:=context.WithTimeout(ctx,42*time.Second)
 defer cancel()
 lookup:=exec.CommandContext(ctx,b.adb,"-s",serial,"shell","pidof",pkg)
 hide(lookup)
 output,err:=lookup.Output()
 if err!=nil{return report,errors.New("Vue990 is not running inside LDPlayer. Open the live view and retry")}
 pid,err:=vueTracePID(string(output))
 if err!=nil{return report,err}
 folder,err:=os.MkdirTemp("","camera-vault-vue990-trace-")
 if err!=nil{return report,errors.New("Cannot prepare a temporary read-only trace")}
 defer os.RemoveAll(folder)
 agent,err:=vueRouteAssets.ReadFile("vue990_route_agent.js")
 if err!=nil{return report,errors.New("Embedded trace agent missing")}
 driver,err:=vueRouteAssets.ReadFile("vue990_route_driver.py")
 if err!=nil{return report,errors.New("Embedded Frida Python driver missing")}
 agentPath:=filepath.Join(folder,"agent.js")
 driverPath:=filepath.Join(folder,"trace_driver.py")
 if os.WriteFile(agentPath,agent,0600)!=nil||os.WriteFile(driverPath,driver,0600)!=nil{
  return report,errors.New("Cannot prepare private trace files")
 }
 cmd:=exec.CommandContext(ctx,python,"-u",driverPath,serial,pid,agentPath)
 hide(cmd)
 cmd.Stderr=io.Discard // Never forward arbitrary traceback or attached-app data.
 raw,runErr:=cmd.Output()
 if ctx.Err()!=nil{
  return report,errors.New("The native trace exceeded its safety deadline. Frida will be detached and no camera settings were changed")
 }
 states:=map[string]bool{}
 sawReady:=false
 noExports:=false
 for _,line:=range strings.Split(string(raw),"\n"){
  line=strings.TrimSpace(line)
  if code:=vueSafeDriverState(line);code!=""{states[code]=true}
  if event,ok:=vueSafeTraceEvent(line);ok{
   if event.Kind=="ready"{sawReady=true}
   if event.Kind=="status"&&event.Value=="no-usable-export"{noExports=true}
   if len(report.Events)<60{report.Events=append(report.Events,event)}
   if event.Kind=="primary"&&event.Value!="unreadable"{report.SDKRoute=event.Value}
  }
 }
 if !sawReady{
  if noExports{
   return report,errors.New("Frida loaded the SDK library but could not install a native hook on its exported functions. This is a trace-agent compatibility issue, not a camera-network issue")
  }
  return report,errors.New(vueRouteFailure(states))
 }
 if runErr!=nil{
  return report,errors.New("The Frida trace attached and installed hooks, but exited unexpectedly before its observation window finished")
 }
 report.Session="completed"
 if states["attach-realm-emulated"] {
  report.Interpretation="The trace attached through Frida's emulated Android realm. This permits observing ARM-translated native code, but it does not confirm camera authentication or independent video."
 }
 if report.SDKRoute=="unresolved"{
  report.Interpretation="Frida hooks were installed, but Vue990 did not invoke an observed SDK creation routine during this session. Reopen the camera live feed to cause a new connection. No account data was accessed."
 }
 return report,nil
}
