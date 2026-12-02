package main

import (
 "bufio"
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

//go:embed vue990_route_agent.js
var vueRouteAgent embed.FS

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
func (b *bridge)traceVueRoute(ctx context.Context)(vueRouteReport,error){
 report:=vueRouteReport{
  Session:"not-started",
  SDKRoute:"unresolved",
  Events:[]vueRouteFinding{},
  Interpretation:"Runtime evidence is sanitized. A candidate SDK family or native call does not confirm successful X5 authentication or independent video.",
 }
 if b.adb==""{return report,errors.New("LDPlayer ADB is unavailable")}
 frida:=findVueFrida()
 if frida==""{return report,errors.New("Frida CLI not found on this PC. This optional native trace requires Frida on Windows and a matching Frida server inside LDPlayer. Nothing was installed or changed.")}
 ctx,cancel:=context.WithTimeout(ctx,35*time.Second)
 defer cancel()
 lookup:=exec.CommandContext(ctx,b.adb,"-s",serial,"shell","pidof",pkg)
 hide(lookup)
 output,e:=lookup.Output()
 if e!=nil{return report,errors.New("Vue990 is not running inside LDPlayer; open its live camera view first")}
 pid,e:=vueTracePID(string(output))
 if e!=nil{return report,e}
 agent,e:=vueRouteAgent.ReadFile("vue990_route_agent.js")
 if e!=nil{return report,errors.New("Embedded Vue990 trace agent is missing")}
 f,e:=os.CreateTemp("","camera-vault-vue990-route-*.js")
 if e!=nil{return report,errors.New("Could not prepare private trace agent")}
 filename:=f.Name()
 defer os.Remove(filename)
 if _,e=f.Write(agent);e!=nil{f.Close();return report,errors.New("Could not prepare private trace agent")}
 if e=f.Close();e!=nil{return report,errors.New("Could not prepare private trace agent")}
 // Pin both ADB and Frida to the same emulator. Never attach by an
 // ambiguous USB-device selector or to an arbitrary user's process.
 cmd:=exec.CommandContext(ctx,frida,"-D",serial,"-p",pid,"-l",filepath.Clean(filename),"--runtime=v8")
 hide(cmd)
 stdout,e:=cmd.StdoutPipe()
 if e!=nil{return report,errors.New("Could not read native route trace")}
 cmd.Stderr=io.Discard // never expose arbitrary Frida errors with possible IDs
 stdin,stdinWriter:=io.Pipe()
 cmd.Stdin=stdin // Frida interactive CLI should not see premature EOF
 defer func(){stdinWriter.Close();stdin.Close()}()
 if e=cmd.Start();e!=nil{return report,errors.New("Frida did not start. Check its installation")}
 events:=make(chan vueRouteFinding,128)
 done:=make(chan struct{})
 go func(){
  defer close(done)
  scanner:=bufio.NewScanner(stdout)
  scanner.Buffer(make([]byte,1024),16384)
  for scanner.Scan(){
   if finding,ok:=vueSafeTraceEvent(scanner.Text());ok{
    select{case events<-finding:default:}
   }
  }
 }()
 timer:=time.NewTimer(30*time.Second)
 defer timer.Stop()
 finished:=false
 for !finished{
  select{
  case finding:=<-events:
   if len(report.Events)<60{report.Events=append(report.Events,finding)}
  case <-done:finished=true
  case <-timer.C:finished=true
  case <-ctx.Done():finished=true
  }
 }
 if cmd.Process!=nil{_ = cmd.Process.Kill()}
 // Release the Go stdin copy goroutine before Wait; leaving io.Pipe open
 // can otherwise deadlock after the Frida process terminates.
 stdinWriter.Close()
 stdin.Close()
 _=cmd.Wait()
 select{case <-done:case <-time.After(time.Second):}
 for {
  select{
  case finding:=<-events:
   if len(report.Events)<60{report.Events=append(report.Events,finding)}
  default:goto drained
  }
 }
drained:
 ready:=false
 for _,finding:=range report.Events{
  if finding.Kind=="ready"{ready=true}
  if finding.Kind=="primary"&&finding.Value!="unreadable"{report.SDKRoute=finding.Value}
 }
 if !ready{return report,errors.New("Frida could not install the Vue990 hooks. Check that Frida server is running inside LDPlayer and matches the Windows Frida version. No credentials were accessed or changed.")}
 report.Session="completed"
 return report,nil
}
