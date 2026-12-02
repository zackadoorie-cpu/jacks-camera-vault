package main
import "testing"
func TestSDKDeviceRouter(t *testing.T){
 cases:=[]struct{id string;want sdkProtocol}{
 {"VSTF123",sdkILnk},{"QHSV123",sdkILnk},{"VSTD123",sdkILnk},{"ISRP123",sdkILnk},
 {"VPHW123",sdkHLP2P},
 {"VPTK123",sdkVeePai},{"VPGG123",sdkVeePai},{"TEGG123",sdkVeePai},{"TEST123",sdkVeePai},
 {"ABCD12345678XYZ",sdkVeePai},{"ABCD1234567XYZ",sdkCS2},{"ABCDnomatch",sdkCS2}}
 for _,c:=range cases{if got:=classifySDKDeviceID(c.id);got!=c.want{t.Fatalf("wrong route: %s",got)}}
 if !acceptsSecondarySDKID("ABCD12345678ABCDE")||acceptsSecondarySDKID("ABCD1234567ABCDE"){t.Fatal("secondary length rule")}
}
