"""Compare Tess type declarations to installed Linux/PAM headers without issuing any calls.

Usage: python3 verify/abi.py SRC OUT TARGET PAM_INCLUDE [C_SYSROOT]
Needs clang, rustc with TARGET, llvm-objcopy, and GNU/Linux headers for TARGET.
"""

import re
import struct
import subprocess
import sys
from pathlib import Path

src, out = map(Path, sys.argv[1:3])
target, pam_include, *sysroot = sys.argv[3:]
out.mkdir(parents=True, exist_ok=True)
video = (src / "crates/tess-face/src/v4l2_sys.rs").read_text()
pam = (src / "crates/pam-tess/src/ffi.rs").read_text()
shadow = (src / "crates/tessd/src/shadow.rs").read_text()
defs, labels, rust, c = [], [], [], []


def add(label, rs, cc):
    labels.append(label)
    rust.append(f"({rs}) as u32")
    c.append(cc)


types = re.findall(r"pub struct (v4l2_\w+) \{\n([^}]+)\n}", video)
if len(types) != 6:
    raise SystemExit("review type inventory")
for name, fields in types:
    declaration = f"pub struct {name} {{\n{fields}\n}}"
    prefix = video[:video.index(declaration)]
    layout = re.search(r"(#\[repr\(C(?:,\s*align\(\d+\))?\)\]\n(?:#\[(?:cfg_attr|derive)\([^\n]+\)\]\n)*)\Z", prefix)
    if layout is None:
        raise SystemExit(f"review layout attributes of {name}")
    defs.append(f"{layout[1]}{declaration}")
    add(f"{name}.size", f"size_of::<{name}>()", f"sizeof(struct {name})")
    add(f"{name}.align", f"align_of::<{name}>()", f"_Alignof(struct {name})")
    for field in re.findall(r"pub (\w+):", fields):
        if field == "_pad":
            continue
        cc = {"type_": "type", "priv_": "priv", "timestamp_sec": "timestamp.tv_sec",
              "timestamp_usec": "timestamp.tv_usec"}.get(field, field)
        add(f"{name}.{field}", f"offset_of!({name}, {field})", f"offsetof(struct {name}, {cc})")

defs.append(re.search(r"pub const fn fourcc\([^}]+}", video)[0])
for source, pattern in ((video, r"V4L2_\w+"), (pam, r"PAM_\w+")):
    for match in re.finditer(rf"^(?:pub )?const ({pattern}): [^;]+;", source, re.MULTILINE):
        defs.append(match[0])
        add(match[1], match[1], match[1])


def c_type(ty):
    ty = ty.strip()
    for prefix, qualifier in (("*mut ", ""), ("*const ", " const")):
        if ty.startswith(prefix):
            return c_type(ty[len(prefix):]) + qualifier + " *"
    return {"c_int": "int", "c_char": "char", "c_void": "void", "PamHandle": "pam_handle_t"}[ty]


externs = re.findall(r'unsafe extern "C" \{\n([^}]+)\n}', pam + "\n" + shadow)
signatures = []
for block in externs:
    for name, params, result in re.findall(r"fn (\w+)\(([^)]*)\)\s*->\s*([^;]+);", block):
        args = [a.strip() for a in params.split(",") if a.strip()]
        args = [a if a == "..." else c_type(a.split(":")[1]) for a in args]
        signatures.append(name)
        add(f"{name}.signature", "1", f"__builtin_types_compatible_p(__typeof__(&{name}), "
            f'{c_type(result)} (*)({", ".join(args)}))')
if sorted(signatures) != ["crypt_ra", "pam_get_item", "pam_get_user", "pam_prompt", "pam_set_item"]:
    raise SystemExit("review external function inventory")

rs = out / "abi.rs"
rs.write_text("#![no_std]\nuse core::ffi::c_int;\nuse core::mem::{size_of,align_of,offset_of};\n"
              + "\n".join(defs)
              + f'\n#[unsafe(no_mangle)] #[unsafe(link_section=".tessabi")] '
                f'pub static TESS_ABI: [u32;{len(labels)}]=[{",".join(rust)}];\n')
cc = out / "abi.c"
cc.write_text("#include <stddef.h>\n#include <time.h>\n#include <linux/videodev2.h>\n"
              "#include <security/pam_modules.h>\n#include <security/pam_ext.h>\n#include <crypt.h>\n"
              '__attribute__((section(".tessabi"),used)) const unsigned TESS_ABI[]={'
              + ",".join(c) + "};\n")
subprocess.run(["rustc", "--crate-type=lib", "--edition=2024", "--emit=obj", "--target", target,
                str(rs), "-o", str(out / "rust.o")], check=True)
subprocess.run(["clang", "-target", target, *(["--sysroot", sysroot[0]] if sysroot else []),
                "-I", pam_include, "-c", str(cc), "-o", str(out / "headers.o")], check=True)
for name in ("rust", "headers"):
    subprocess.run(["llvm-objcopy", "--dump-section", f".tessabi={out}/{name}.bin",
                    str(out / f"{name}.o")], check=True)
values = [struct.unpack(f"<{len(labels)}I", (out / f"{name}.bin").read_bytes())
          for name in ("rust", "headers")]
diff = [(label, r, h) for label, r, h in zip(labels, *values) if r != h]
print(f"{target}: {len(labels) - len(diff)}/{len(labels)} declarations agree")
for label, r, h in diff:
    print(f"  {label}: Rust {r}, headers {h}")
sys.exit(int(bool(diff)))
