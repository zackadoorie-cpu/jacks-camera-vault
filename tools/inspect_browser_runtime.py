"""Inspect public vendor examples for runtime installer links and interface shapes."""
import io, re, sys, zipfile, urllib.parse
with zipfile.ZipFile(sys.argv[1]) as outer:
    name=next(n for n in outer.namelist() if n.endswith("Html版本.zip"))
    if outer.getinfo(name).file_size>20*1024*1024: raise ValueError("Nested archive too large")
    with zipfile.ZipFile(io.BytesIO(outer.read(name))) as inner:
        for name in inner.namelist():
            if not name.endswith(("demo_RealTime.html","wsSocket.js")): continue
            if inner.getinfo(name).file_size>200000: continue
            text=inner.read(name).decode("utf-8",errors="replace")
            print("Example:",name)
            for url in sorted(set(re.findall(r'https?://[^\s"\'<>]+',text))):
                u=urllib.parse.urlsplit(url)
                # Only public software installer links, never API tokens, queries, or sample account values.
                if not u.query and not u.fragment and u.path.lower().endswith((".exe",".msi",".zip")):
                    print("Public runtime download:",url)
            for line in text.splitlines():
                if re.search(r'\b(?:InitSocket|connectDev|disconnectDev|onConnected|onLogin|onMessage|onmessage|onopen|wsUrl|onVideo|onPlay|onStream)\b',line):
                    # Redact literals except local socket endpoint and method/event names.
                    line=re.sub(r'(["\'])(?:\\.|(?!\1).)*\1',lambda m:m.group(0) if re.fullmatch(r'["\'](?:wss?://(?:127\.0\.0\.1|localhost)(?::\d+)?/?|[A-Za-z_][A-Za-z_0-9]{0,30})["\']',m.group(0)) else '<literal>',line)
                    print("Interface:",repr(line.strip()[:400]))
