package main

import (
 "strings"
 "testing"
)

func TestVueRouteEventAllowlist(t *testing.T) {
 accepted:=[]string{
  "X5ROUTE:{\"kind\":\"ready\",\"value\":\"hooks-installed\"}",
  "[Local::Vue990] X5ROUTE:{\"kind\":\"primary\",\"value\":\"V2/XQP2P candidate\"}",
  "X5ROUTE:{\"kind\":\"transport\",\"value\":\"PPCS_ConnectByServer called\"}",
  "X5ROUTE:{\"kind\":\"call\",\"value\":\"jni-connect-126\"}",
 }
 for _,s:=range accepted{if _,ok:=vueSafeTraceEvent(s);!ok{t.Fatalf("rejected allowable finding %s",s)}}
 denied:=[]string{
  "camera-id:ABC123",
  "X5ROUTE:{\"kind\":\"primary\",\"value\":\"VSTF123SECRET\"}",
  "X5ROUTE:{\"kind\":\"secret\",\"value\":\"user-password\"}",
  "X5ROUTE:{\"kind\":\"primary\",\"value\":\"V2/XQP2P candidate\",\"deviceId\":\"SECRET\"}",
  "X5ROUTE:{\"kind\":\"call\",\"value\":\"jni-connect-126\"}JUNK",
  "X5ROUTE:{\"kind\":\"call\",\"value\":\"jni-login\",\"kind\":\"call\",\"value\":\"jni-login\"}",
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
