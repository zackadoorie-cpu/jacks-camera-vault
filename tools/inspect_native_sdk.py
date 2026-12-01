"""Report public archive interfaces only. Do not execute, extract or publish vendor binaries."""
import sys, zipfile, io, pathlib, re, struct
MAX=200*1024*1024
def inspect(z,depth=0):
    entries=z.infolist()
    if len(entries)>10000 or sum(e.file_size for e in entries)>500*1024*1024: raise ValueError("Archive exceeds limits")
    for e in entries:
        p=pathlib.PurePosixPath(e.filename)
        if e.is_dir() or p.is_absolute() or ".." in p.parts: continue
        ext=p.suffix.lower()
        print(repr(str(p)),e.file_size)
        if ext==".zip" and depth<2 and e.file_size<=MAX:
            with zipfile.ZipFile(io.BytesIO(z.read(e))) as sub: inspect(sub,depth+1)
        elif ext in {".h",".hpp",".idl",".cs",".cpp",".html",".js",".vb",".pas"} and e.file_size<250000:
            data=z.read(e).decode("utf-8",errors="replace")
            names=sorted(set(re.findall(r"\b(?:[A-Za-z_$][\w$]*\.)?([A-Za-z_$][\w$]*(?:login|connect|play|stream|preview|init|search|device|camera|snapshot|capture|frame)[\w$]*)\s*\(",data,re.I)))
            if names: print("Interface names:",repr(names[:100]))
        elif ext in {".dll",".ocx",".exe"} and e.file_size<50*1024*1024:
            with z.open(e) as f:
                head=f.read(4096)
            if head[:2]==b"MZ" and len(head)>64:
                off=struct.unpack_from("<I",head,60)[0]
                if off+6<=len(head) and head[off:off+4]==b"PE\0\0": print("PE machine:",hex(struct.unpack_from("<H",head,off+4)[0]))
with zipfile.ZipFile(sys.argv[1]) as z: inspect(z)
