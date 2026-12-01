"""Summarize public ActiveX API declarations; no execution or vendor files in repo."""
import re, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    for n in z.namelist():
        if not n.endswith(("axremote1.h","IPCamDemoDlg.cpp","IPCamDemo.rc","view.html","view2.html")): continue
        if z.getinfo(n).file_size>100000: continue
        s=z.read(n).decode("utf-8",errors="replace")
        print("Source:",n)
        if n.endswith("axremote1.h"):
            for m in re.finditer(r"(?m)^\s*(?:virtual\s+)?(?:BOOL|bool|void|long|short|CString|LPDISPATCH|int|VARIANT|BSTR|double|float|unsigned long)\s+(\w+)\s*\(([^;\n{}]*)\)",s):
                if re.search(r"connect|login|capture|snapshot|picture|frame|device|init|start|stop|user|password|uid",m.group(1),re.I):
                    print("Declaration:",m.group(1),repr(m.group(2)))
            for m in re.finditer(r"\b(?:CLSID|GUID)\b[^\n]{0,200}",s):
                print("Class:",repr(m.group(0)))
        elif n.endswith(".rc") or n.endswith(".html"):
            for m in re.finditer(r"(?:classid\s*=\s*['\"]?(?:clsid:)?|[\"]\{)([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})",s,re.I):
                print("Class identifier:",m.group(1))
        elif n.endswith(".cpp"):
            for m in re.finditer(r"\b(\w+)\.(\w+)\s*\(([^()\n]{0,200})\)",s):
                if not re.search(r"connect|login|capture|snapshot|picture|frame|device|init|start|stop|user|password|uid",m.group(2),re.I):continue
                args=re.sub(r'(["\'])(?:\\.|(?!\1).)*\1',"<literal>",m.group(3))
                print("Call:",m.group(2),repr(args))
