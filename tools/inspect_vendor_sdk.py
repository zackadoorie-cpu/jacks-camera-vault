"""Inspect nested vendor examples without executing or extracting vendor code."""
import hashlib
import io
import pathlib
import re
import sys
import zipfile
import xml.etree.ElementTree as ET

MAX = 200 * 1024 * 1024
EXT = {".pdf", ".doc", ".docx", ".md", ".txt", ".h", ".hpp", ".dll", ".lib", ".html", ".js", ".vue", ".exe", ".chm", ".zip", ".ts"}
API = re.compile(r"\b(?:[\w$]+\.)?(?:[\w$]*(?:login|logout|connect|play|stream|preview|init|device|camera|record)[\w$]*)\s*\(", re.I)
def inspect(z, depth=0):
    entries=z.infolist()
    if len(entries)>20000: raise ValueError("Too many entries")
    total=sum(e.file_size for e in entries)
    if total>500*1024*1024: raise ValueError("Uncompressed size limit")
    for e in entries:
        p=pathlib.PurePosixPath(e.filename)
        if e.is_dir() or p.is_absolute() or ".." in p.parts or "node_modules" in p.parts: continue
        suffix=p.suffix.lower()
        if suffix in EXT: print("  "*depth+repr(str(p)),e.file_size)
        if suffix==".zip" and depth<2 and e.file_size<=MAX:
            with zipfile.ZipFile(io.BytesIO(z.read(e))) as nested: inspect(nested,depth+1)
        elif suffix in {".html",".vue",".js",".ts"} and e.file_size<=150000 and not p.name.endswith(".min.js"):
            data=z.read(e).decode("utf-8",errors="replace")
            names=sorted(set(m.group(0).rstrip("( ").strip() for m in API.finditer(data)))
            if names: print("  "*depth+"API identifiers:",repr(names[:100]))
            if p.name in {"wsSocket.js","device.js","demo_RealTime.html","demo.html"}:
                print("  "*depth+"Socket transport:", repr(sorted(set(re.findall(r"\b(?:WebSocket|RTCPeerConnection|MediaSource|RTSP|wss?://|https?://|localhost|127\.0\.0\.1)\b",data)))))
                for obj in ("userInfo","dev","device","options","config"):
                    props=sorted(set(re.findall(r"\b"+obj+r"\.([A-Za-z_$][\w$]*)",data)))
                    if props: print("  "*depth+"Fields of "+obj+":",repr(props))
                for m in re.finditer(r"\bnew\s+WebSocket\s*\(([^()\n]{0,150})\)",data):
                    arg=m.group(1)
                    # Show fixed host only when it is loopback; redact other literal values.
                    arg=re.sub(r"(['\"])(?:\\.|(?!\1).)*\1",lambda x:x.group(0) if re.fullmatch(r"['\"]wss?://(?:localhost|127\.0\.0\.1)(?::[0-9]+)?/?['\"]",x.group(0)) else "<literal>",arg)
                    print("  "*depth+"Socket constructor:",repr(arg))
                for m in re.finditer(r"<(?:input|video|canvas)\b[^>]{0,250}>",data,re.I):
                    ids=re.findall(r"\b(?:id|name)\s*=\s*['\"]([\w-]+)['\"]",m.group(0))
                    if ids: print("  "*depth+"UI field identifiers:",repr(ids))

                # Print interface shapes only; do not emit literal argument values or samples.
                for m in re.finditer(r"(?:\b(?:function\s+)?(?:[A-Za-z_$][\w$]*\.)?)(InitSocket|Login|connectDev|disconnectDev|_connectDev|addDevice|startLiveStream|player|Device)\s*\(([^()\n]{0,250})\)",data):
                    args=m.group(2)
                    args=re.sub(r"(['\"])(?:\\.|(?!\1).)*\1","<literal>",args)
                    args=re.sub(r"\b\d+\b","<number>",args)
                    if re.fullmatch(r"[\w.$,\s<>\[\]{}:=?&|!+-]*",args):
                        print("  "*depth+"Interface:",repr(m.group(1)+"("+args+")"))
        elif suffix==".docx" and e.file_size<=2*1024*1024:
            with zipfile.ZipFile(io.BytesIO(z.read(e))) as doc:
                xml=doc.read("word/document.xml")
                root=ET.fromstring(xml)
                ns={"w":"http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
                lines=["".join(n.text or "" for n in p.findall(".//w:t",ns)) for p in root.findall(".//w:p",ns)]
                # Report method names and non-secret parameter labels, not example credentials.
                for line in lines:
                    if re.search(r"InitSocket|connectDev|disconnectDev|startLiveStream|WebSocket",line,re.I):
                        print("  "*depth+"Documentation API names:",repr(sorted(set(re.findall(r"\b(?:InitSocket|connectDev|disconnectDev|startLiveStream|WebSocket)\b",line,re.I)))))
def main():
    path=pathlib.Path(sys.argv[1])
    if path.stat().st_size>MAX: raise ValueError("Archive exceeds size limit")
    with path.open("rb") as f: print("Archive SHA-256:",hashlib.file_digest(f,"sha256").hexdigest())
    with zipfile.ZipFile(path) as z: inspect(z)
    print("No vendor code executed; no device identifiers or credentials requested.")
if __name__=="__main__": main()
