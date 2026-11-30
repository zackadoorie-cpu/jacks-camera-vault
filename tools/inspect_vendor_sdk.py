"""Inspect nested vendor examples without executing or extracting vendor code."""
import hashlib
import io
import pathlib
import re
import sys
import zipfile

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
def main():
    path=pathlib.Path(sys.argv[1])
    if path.stat().st_size>MAX: raise ValueError("Archive exceeds size limit")
    with path.open("rb") as f: print("Archive SHA-256:",hashlib.file_digest(f,"sha256").hexdigest())
    with zipfile.ZipFile(path) as z: inspect(z)
    print("No vendor code executed; no device identifiers or credentials requested.")
if __name__=="__main__": main()
