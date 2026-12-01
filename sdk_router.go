package main

// Reflects native libOKSMARTPPCS.so GetIface routing by its INTERNAL SDK
// device ID, not necessarily the account-facing VUID shown to the user.
type sdkProtocol string
const(
 sdkCS2 sdkProtocol="CS2/PPCS (V1)"
 sdkILnk sdkProtocol="iLnk/XQP2P (V2)"
 sdkHLP2P sdkProtocol="HLP2P (V3)"
 sdkVeePai sdkProtocol="VEEPAI/HLP2P (V4)"
)
func classifySDKDeviceID(id string)sdkProtocol{
 prefix:=id
 if len(prefix)>4{prefix=prefix[:4]}
 switch prefix{
 case "VSTF","QHSV","VSTD","ISRP":return sdkILnk
 case "VPHW":return sdkHLP2P
 case "VPTK","VPGG","TEGG","TEST":return sdkVeePai
 }
 count:=0
 for _,c:=range id{if c>='0'&&c<='9'{count++}}
 if count==8{return sdkVeePai}
 return sdkCS2
}
func acceptsSecondarySDKID(id string)bool{return len(id)==17}
