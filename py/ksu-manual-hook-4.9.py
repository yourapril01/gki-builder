#!/usr/bin/env python3
"""
KernelSU hook helper for Linux 4.9 (arm64) kernels, fork-agnostic.

  probe <kernel-src>   Inspect drivers/kernelsu, print a report to STDERR and
                       machine-readable lines to STDOUT:
                         MODE=manual_v16|manual_v15|kprobes
                         ENABLE=CONFIG_A CONFIG_B
                         DISABLE=CONFIG_C
                       Exit 3 if the KernelSU tree offers no hook mode that can
                       work on 4.9 (e.g. syscall-table-only forks).
  apply <kernel-src>   For manual_* modes: inject the manual hooks into the
                       kernel tree (idempotent, anchored on 4.9 function headers).

Env: KSU_HOOK_MODE=manual_v16|manual_v15|kprobes forces a mode (default: auto).

Why not manual-hook-v1_x.patch? Those use ksys_read() / do_faccessat(..., flags)
as context, which 4.9 does not have, so read/faccessat hunks cannot apply.
"""
import os
import re
import sys
from pathlib import Path

KSU_DIRS = ("drivers/kernelsu", "drivers/staging/kernelsu")
MODES = ("manual_v16", "manual_v15", "kprobes")


def log(*a):
    print(*a, file=sys.stderr)


# --------------------------------------------------------------------- probe
def ksu_root(ksrc: Path):
    for d in KSU_DIRS:
        if (ksrc / d).is_dir():
            return ksrc / d
    return None


def read_tree(root: Path) -> dict:
    files = {}
    for dp, _, fs in os.walk(root, followlinks=True):
        for f in fs:
            if f.endswith((".c", ".h")) or f in ("Kbuild", "Makefile") or f.startswith("Kconfig"):
                p = Path(dp) / f
                try:
                    files[str(p.relative_to(root))] = p.read_text(errors="ignore")
                except OSError:
                    pass
    return files


def kernel_has_syscall_fn_t(ksrc: Path) -> bool:
    pat = re.compile(r"typedef[^;]*\(\s*\*\s*syscall_fn_t\s*\)")
    for d in ("arch/arm64", "include/linux", "include/asm-generic"):
        for dp, _, fs in os.walk(ksrc / d):
            for f in fs:
                if f.endswith(".h"):
                    try:
                        if pat.search((Path(dp) / f).read_text(errors="ignore")):
                            return True
                    except OSError:
                        pass
    return False


def detect(ksrc: Path):
    root = ksu_root(ksrc)
    if root is None:
        log("[x] no drivers/kernelsu (or drivers/staging/kernelsu) in kernel tree")
        return None
    files = read_tree(root)
    allsrc = "\n".join(files.values())

    kconf = sorted({
        s
        for n, t in files.items() if os.path.basename(n).startswith("Kconfig")
        for s in re.findall(r"^\s*(?:menu)?config\s+(\w+)", t, re.M)
    })
    refs = sorted(set(re.findall(
        r"\b(?:CONFIG_)?(KSU\w*(?:HOOK|KPROBE\w*|SYSCALL\w*|TRACEPOINT\w*)\w*)\b", allsrc)))
    known = set(kconf) | set(refs)
    uses_kprobes = bool(re.search(r"\bregister_kprobes?\b", allsrc))
    has_table = "ksu_syscall_table" in allsrc

    kp_syms = [x for x in kconf if re.search(r"KPROBE", x)] or \
              [x for x in sorted(known) if re.fullmatch(r"KSU\w*KPROBE\w*HOOK\w*", x)]
    kp_sym = kp_syms[0] if kp_syms else None
    fn_t_missing = "syscall_fn_t" in allsrc and not kernel_has_syscall_fn_t(ksrc)

    forced = os.environ.get("KSU_HOOK_MODE", "").strip()
    if forced and forced != "auto":
        mode = forced if forced in MODES else "invalid"
    elif "KSU_MANUAL_HOOK" in known:
        mode = "manual_v16"
    elif kp_sym:
        mode = "manual_v15"
    elif has_table or fn_t_missing:
        mode = "syscall_table"
    elif uses_kprobes:
        mode = "kprobes"
    else:
        mode = "unknown"

    log(f"[probe] KernelSU dir      : {root}")
    log(f"[probe] Kconfig symbols   : {' '.join(kconf) or '(none)'}")
    log(f"[probe] hook-ish symbols  : {' '.join(refs) or '(none)'}")
    log(f"[probe] uses kprobes      : {uses_kprobes}")
    log(f"[probe] syscall-table hook: {has_table}")
    log(f"[probe] uses syscall_fn_t, absent in kernel: {fn_t_missing}")
    log(f"[probe] kprobe toggle sym : {kp_sym or '(none)'}")
    log(f"[probe] hook files        : {' '.join(sorted(n for n in files if 'hook' in n)) or '(none)'}")
    log(f"[probe] selected mode     : {mode}")
    return dict(mode=mode, kconf=kconf, known=known, kp_sym=kp_sym)


def cmd_probe(ksrc: Path) -> int:
    d = detect(ksrc)
    if d is None:
        return 2
    mode, kconf = d["mode"], d["kconf"]
    hook_syms = [s for s in kconf if "HOOK" in s]

    if mode in ("manual_v16", "manual_v15"):
        keep = "KSU_MANUAL_HOOK" if mode == "manual_v16" else None
        enable = ["CONFIG_KSU_MANUAL_HOOK"] if keep and keep in kconf else []
        disable = [f"CONFIG_{s}" for s in hook_syms if s != keep]
        kp = d["kp_sym"]
        if mode == "manual_v15" and kp and kp in kconf and f"CONFIG_{kp}" not in disable:
            disable.append(f"CONFIG_{kp}")
        if mode == "manual_v16" and not enable:
            log("[!] KSU_MANUAL_HOOK is referenced but is not a Kconfig symbol; "
                "kernel-side hooks will be unconditional under CONFIG_KSU")
    elif mode == "kprobes":
        enable, disable = ["CONFIG_KPROBES"], []
    else:
        log("")
        log("[x] This KernelSU offers no hook mode usable on kernel 4.9.")
        if mode == "syscall_table":
            log("    This is the v3 syscall-dispatcher/LSM hook generation (hook/<arch>/syscall_hook.c,")
            log("    patch_memory.c). It needs the pt_regs syscall ABI of 4.19+, which 4.9 lacks;")
            log("    faking syscall_fn_t would compile but crash at runtime, so it is not attempted.")
            log("    Use KernelSU-Next's non-GKI line instead: official docs use branch 'legacy'")
            log("    (setup.sh ... legacy); check that repo's branch list for a susfs flavour.")
        if mode == "invalid":
            log(f"    KSU_HOOK_MODE must be one of: {', '.join(MODES)}")
        log("    Use a KernelSU fork/branch that still supports non-GKI (manual hook or")
        log("    kprobes), or force a mode with KSU_HOOK_MODE if you know what you are doing.")
        return 3

    print(f"MODE={mode}")
    print("ENABLE=" + " ".join(enable))
    print("DISABLE=" + " ".join(disable))
    return 0


# --------------------------------------------------------------------- apply
def guard_for(d) -> str:
    if d["mode"] == "manual_v16":
        sym = "KSU_MANUAL_HOOK"
        if sym in d["kconf"]:
            return f"#if defined(CONFIG_KSU) && defined(CONFIG_{sym})"
        return "#if defined(CONFIG_KSU)"
    return f"#if defined(CONFIG_KSU) && !defined(CONFIG_{d['kp_sym']})"


def make_hooks(g: str, mode: str):
    def block(*lines):
        return g + "\n" + "\n".join(lines) + "\n#endif\n"

    hooks = [
        dict(
            name="input_event", file="drivers/input/input.c",
            sig=r"void input_event\(struct input_dev \*dev,",
            after=r"\tunsigned long flags;\n",
            decl=block("extern bool ksu_input_hook __read_mostly;",
                       "extern int ksu_handle_input_handle_event(unsigned int *type, unsigned int *code, int *value);") + "\n",
            call=block("\tif (unlikely(ksu_input_hook))",
                       "\t\tksu_handle_input_handle_event(&type, &code, &value);"),
        ),
        dict(
            name="execve", file="fs/exec.c",
            sig=r"SYSCALL_DEFINE3\(execve,",
            decl=block("__attribute__((hot))",
                       "extern int ksu_handle_execve_sucompat(int *fd, const char __user **filename_user,",
                       "\t\t\t\tvoid *__never_use_argv, void *__never_use_envp,",
                       "\t\t\t\tint *__never_use_flags);") + "\n",
            call=block("\tksu_handle_execve_sucompat((int *)AT_FDCWD, &filename, NULL, NULL, NULL);"),
        ),
        dict(
            name="execve_compat", file="fs/exec.c",
            sig=r"COMPAT_SYSCALL_DEFINE3\(execve,",
            decl="",
            call=block("\tksu_handle_execve_sucompat((int *)AT_FDCWD, &filename, NULL, NULL, NULL);"),
            required=False,
        ),
        dict(
            name="faccessat", file="fs/open.c",
            sig=r"SYSCALL_DEFINE3\(faccessat,",
            after=r"\tunsigned int lookup_flags = LOOKUP_FOLLOW;\n",
            decl=block("__attribute__((hot))",
                       "extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user,",
                       "\t\t\t\tint *mode, int *flags);") + "\n",
            call=block("\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);"),
        ),
        dict(
            name="read", file="fs/read_write.c",
            sig=r"SYSCALL_DEFINE3\(read,",
            after=r"\tssize_t ret = -EBADF;\n",
            decl=block("extern bool ksu_vfs_read_hook __read_mostly;",
                       "extern int ksu_handle_sys_read(unsigned int fd, char __user **buf_ptr,",
                       "\t\t\tsize_t *count_ptr);") + "\n",
            call=block("\tif (unlikely(ksu_vfs_read_hook))",
                       "\t\tksu_handle_sys_read(fd, &buf, &count);"),
        ),
        dict(
            name="newfstatat", file="fs/stat.c",
            sig=r"SYSCALL_DEFINE4\(newfstatat,",
            after=r"\tint error;\n",
            decl=block("__attribute__((hot))",
                       "extern int ksu_handle_stat(int *dfd, const char __user **filename_user,",
                       "\t\t\t\tint *flags);") + "\n",
            call=block("\tksu_handle_stat(&dfd, &filename, &flag);"),
        ),
        dict(
            name="fstatat64", file="fs/stat.c",
            sig=r"SYSCALL_DEFINE4\(fstatat64,",
            after=r"\tint error;\n",
            decl="",
            call=block("\tksu_handle_stat(&dfd, &filename, &flag);"),
            required=False,
        ),
    ]
    if mode == "manual_v16":  # reboot hook only exists in spec v1.6
        hooks.append(dict(
            name="reboot", file="kernel/reboot.c",
            sig=r"SYSCALL_DEFINE4\(reboot,",
            after=r"\tint ret = 0;\n",
            decl=block("__attribute__((hot))",
                       "extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user **arg);") + "\n",
            call=block("\tksu_handle_sys_reboot(magic1, magic2, cmd, &arg);"),
        ))
    return hooks


def inject(root: Path, h: dict) -> bool:
    name, required = h["name"], h.get("required", True)
    lvl = "[x]" if required else "[!]"
    path = root / h["file"]
    if not path.is_file():
        log(f"{lvl} {name}: {h['file']} not found")
        return not required

    src = path.read_text(encoding="utf-8", errors="surrogateescape")
    tag = f"/* ksu-manual-hook: {name} */"
    if tag in src:
        log(f"[=] {name}: already applied")
        return True

    m = re.search(r"^" + h["sig"] + r"[^{;]*?\n\{\n", src, re.M)
    if not m:
        log(f"{lvl} {name}: anchor not found in {h['file']} ({h['sig']})")
        return not required

    body = m.end()
    pos, call = body, h["call"]
    if h.get("after"):
        am = re.search(h["after"], src[body:body + 800])
        if am:
            pos = body + am.end()
            call = "\n" + call
        else:
            log(f"[!] {name}: declarations anchor not found, inserting right after '{{'")

    new = src[:m.start()] + tag + "\n" + h["decl"] + src[m.start():pos] + call + src[pos:]
    path.write_text(new, encoding="utf-8", errors="surrogateescape")
    log(f"[+] {name}: hooked {h['file']}")
    return True


def check_ksu_symbols(ksrc: Path, mode: str):
    root = ksu_root(ksrc)
    blob = "\n".join(read_tree(root).values()) if root else ""
    want = ["ksu_input_hook", "ksu_vfs_read_hook", "ksu_handle_input_handle_event",
            "ksu_handle_execve_sucompat", "ksu_handle_faccessat", "ksu_handle_stat",
            "ksu_handle_sys_read"]
    if mode == "manual_v16":
        want.append("ksu_handle_sys_reboot")
    missing = [s for s in want if s not in blob]
    if missing:
        log("[!] KernelSU side does not mention: " + ", ".join(missing))
        log("    -> its hook spec may differ from what this script injects; expect link errors")
    else:
        log("[=] KernelSU side provides all expected hook symbols")


def cmd_apply(ksrc: Path) -> int:
    d = detect(ksrc)
    if d is None:
        return 2
    if not d["mode"].startswith("manual_"):
        log(f"[=] mode {d['mode']}: nothing to inject")
        return 0
    g = guard_for(d)
    ok = all([inject(ksrc, h) for h in make_hooks(g, d["mode"])])  # no short-circuit
    check_ksu_symbols(ksrc, d["mode"])
    if not ok:
        log("[ERROR] manual hook injection incomplete")
        return 1
    log("[OK] manual hooks applied")
    return 0


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("probe", "apply"):
        sys.exit(__doc__)
    ksrc = Path(sys.argv[2]).resolve()
    sys.exit(cmd_probe(ksrc) if sys.argv[1] == "probe" else cmd_apply(ksrc))


if __name__ == "__main__":
    main()
