//go:build windows

package main

import("net";"syscall")

func enableUDPBroadcast(conn *net.UDPConn)error{
 raw,e:=conn.SyscallConn();if e!=nil{return e}
 var socketErr error
 if e=raw.Control(func(fd uintptr){
  socketErr=syscall.SetsockoptInt(syscall.Handle(fd),syscall.SOL_SOCKET,syscall.SO_BROADCAST,1)
 });e!=nil{return e}
 return socketErr
}
