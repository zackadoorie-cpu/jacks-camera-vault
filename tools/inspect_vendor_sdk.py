"""Inventory a public vendor ZIP without extracting or executing vendor code."""
import hashlib
import pathlib
import sys
import zipfile

def main():
    path = pathlib.Path(sys.argv[1])
    if path.stat().st_size > 200 * 1024 * 1024:
        raise ValueError("Archive exceeds size limit")
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    print("Archive SHA-256:", digest)
    with zipfile.ZipFile(path) as z:
        entries = z.infolist()
        if len(entries) > 20000:
            raise ValueError("Too many entries")
        print("Archive entries:", len(entries))
        print("Candidate documentation and interfaces:")
        for entry in entries:
            p = pathlib.PurePosixPath(entry.filename)
            if entry.is_dir() or p.is_absolute() or ".." in p.parts:
                continue
            if p.suffix.lower() in {".pdf", ".doc", ".docx", ".md", ".txt", ".h", ".hpp", ".dll", ".lib", ".html", ".js", ".exe", ".chm", ".zip"}:
                # repr prevents filename escape sequences from acting as runner commands.
                print(repr(str(p)), entry.file_size)
    print("No vendor binaries or documents extracted or redistributed.")

if __name__ == "__main__":
    main()
