# pe-timestomp

Rewrites the build timestamps stored inside a Windows PE file (`.exe` / `.dll`)
so the binary reports a compile date you choose. It patches the `TimeDateStamp`
everywhere it appears and recomputes the PE checksum so the image still loads,
working in place so the file's NTFS created/modified/accessed times stay as they
were — the only change is inside the PE.

## Usage

```
python pe-timestomp.py <path_to_exe_or_dll> "YYYY-MM-DD HH:MM:SS" [--dry-run]
```

```powershell
python pe-timestomp.py example.dll "2023-10-27 06:49:01"
```

One command, no required options. The time is read as **UTC**, the file is
patched **in place** (NTFS created/modified/accessed times are left untouched),
and the PE checksum is recomputed so the image stays loadable. Requires Python
3.8+, standard library only.

Use `--dry-run` to preview every field that would change without writing.

## What gets patched

`TimeDateStamp` in the NT File Header, Export Directory, every Resource
Directory node, and each Debug Directory entry, plus the internal timestamp in
CodeView `NB10` records.
