//go:build windows && vendorhost

package main

import _ "embed"

//go:embed vendorhost.exe
var vendorHostPayload []byte
