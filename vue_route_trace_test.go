package main

import (
 "errors"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestVueRouteEventAllowlist(t *testing.T) {
 accepted:=[]string{
  "X5ROUTE:{\"kind\":\"ready\",\"value\":\"hooks-installed\"}",
  "[Local::Vue990] X5ROUTE:{\"kind\":\"primary\",\"value\":\"V2/XQP2P candidate\"}",
  "X5ROUTE:{\"kind\":\"transport\",\"value\":\"PPCS_ConnectByServer called\"}",
  "X5ROUTE:{\"kind\":\"call\",\"value\":\"jni-connect-126\"}",
  "X5ROUTE:{\"kind\":\"status\",\"value\":\"no-usable-export\"}",
 }
 for _,s:=range accepted{if _,ok:=vueSafeTraceEvent(s);!ok{t.Fatalf("rejected allowable finding %s",s)}}
 denied:=[]string{
  "camera-id:ABC123",
  "X5ROUTE:{\"kind\":\"primary\",\"value\":\"VSTF123SECRET\"}",
  "X5ROUTE:{\"kind\":\"secret\",\"value\":\"user-password\"}",
  "X5ROUTE:{\"kind\":\"primary\",\"value\":\"V2/XQP2P candidate\",\"deviceId\":\"SECRET\"}",
  "X5ROUTE:{\"kind\":\"call\",\"value\":\"jni-connect-126\"}JUNK",
 }
 for _,s:=range denied{
  if _,ok:=vueSafeTraceEvent(s);ok {t.Fatalf("accepted non-allowlisted trace output %s",s)}
 }
 if _,ok:=vueSafeTraceEvent(strings.Repeat("X",9000));ok{t.Fatal("accepted oversized line")}
}
func TestVueTracePIDValidation(t *testing.T) {
 for _,s:=range []string{"26341\n","26341 26342\n"}{
  if pid,e:=vueTracePID(s);e!=nil||pid!="26341"{t.Fatalf("pid parse %q: %q %v",s,pid,e)}
 }
 for _,s:=range []string{"","0","-1","not-a-pid","999999999999999999","123; echo bad"}{
  if _,e:=vueTracePID(s);e==nil{t.Fatalf("accepted pid %q",s)}
 }
}

func TestFindVueFridaFromPythonUserScripts(t *testing.T) {
 root:=t.TempDir()
 roaming:=filepath.Join(root,"Roaming")
 userScripts:=filepath.Join(roaming,"Python","Python313","Scripts")
 if err:=os.MkdirAll(userScripts,0700);err!=nil{t.Fatal(err)}
 exe:=filepath.Join(userScripts,"frida.exe")
 if err:=os.WriteFile(exe,[]byte("stub"),0600);err!=nil{t.Fatal(err)}
 noPath:=func(string)(string,error){return "",errors.New("not in PATH")}
 if found:=locateVueFrida("",roaming,"",noPath);found!=exe{
  t.Fatalf("expected automatic pip --user discovery %q, got %q",exe,found)
 }
 if found:=locateVueFrida(filepath.Join(root,"missing.exe"),roaming,"",noPath);found!=exe{
  t.Fatalf("bad override should not hide installed CLI, got %q",found)
 }
 local:=filepath.Join(root,"Local")
 localScripts:=filepath.Join(local,"Programs","Python","Python312","Scripts")
 if err:=os.MkdirAll(localScripts,0700);err!=nil{t.Fatal(err)}
 localExe:=filepath.Join(localScripts,"frida.exe")
 if err:=os.WriteFile(localExe,[]byte("stub"),0600);err!=nil{t.Fatal(err)}
 if found:=locateVueFrida("","",local,noPath);found!=localExe{
  t.Fatalf("expected local Python installation %q, got %q",localExe,found)
 }
 if found:=locateVueFrida(localExe,roaming,local,noPath);found!=localExe{
  t.Fatalf("explicit override must win, got %q",found)
 }
 if found:=locateVueFrida("",roaming,local,func(string)(string,error){return exe,nil});found!=exe{
  t.Fatalf("valid PATH CLI should win, got %q",found)
 }
}

func TestVueDriverStateWhitelist(t *testing.T){
 for _,state:=range []string{"script-loaded","process-attached","device-unreachable","agent-script-error","process-attach-failed","attach-process-gone","attach-enumeration-failed","attach-permission-denied","attach-timed-out","attach-emulator-incompatible","attach-transport-lost","attach-not-supported","attach-unknown","attach-realm-native","attach-realm-emulated","attach-native-unsupported","attach-both-realms-unsupported","attach-emulated-permission-denied","attach-emulated-timed-out","attach-emulated-failed"}{
  if got:=vueSafeDriverState("X5STATE:"+state);got!=state{t.Errorf("rejected known state %q got %q",state,got)}
 }
 for _,value:=range []string{
  "password:supersecret",
  "X5STATE:token-secret",
  "X5STATE:script-loaded\nX5STATE:bad",
  "X5STATE:script-loaded 127.0.0.1",
  "DEBUG:script-loaded",
 }{
  if got:=vueSafeDriverState(value);got!=""{t.Errorf("accepted arbitrary driver data %q",value)}
 }
}
func TestVueTraceFailureSpecificity(t *testing.T){
 inputs:=[]struct{state,contains string}{
  {"device-unreachable","could not reach LDPlayer"},
  {"process-attach-failed","could not attach"},
  {"script-load-failed","trace script"},
  {"agent-script-error","JavaScript runtime error"},
  {"script-loaded","SDK library or its hooks"},
  {"python-frida-missing","Python module"},
  {"attach-process-gone","restarted or its process ended"},
  {"attach-enumeration-failed","could not verify"},
  {"attach-permission-denied","process-access restrictions"},
  {"attach-timed-out","timed out"},
  {"attach-emulator-incompatible","native-bridge"},
  {"attach-transport-lost","connection to LDPlayer closed"},
  {"attach-not-supported","unsupported"},
  {"attach-unknown","unclassified attachment failure"},
  {"attach-both-realms-unsupported","both native and emulated"},
  {"attach-emulated-permission-denied","blocked by Android process permissions"},
  {"attach-emulated-timed-out","emulated fallback timed out"},
  {"attach-emulated-failed","emulated fallback failed"},
 }
 for _,test:=range inputs{
  text:=vueRouteFailure(map[string]bool{test.state:true})
  if !strings.Contains(text,test.contains){t.Errorf("%s: bad classification %q",test.state,text)}
  if strings.Contains(text,"uid="){t.Errorf("unsafe raw data in %s",test.state)}
 }
}
