#!/usr/bin/env python3
"""Port the hunks of 50_add_susfs_in_kernel-4.9.patch that `patch` rejects on
the exynos9810 tree. Anchors on function names, not line context, and is
idempotent. Usage: susfs-4.9-fix.py <kernel-source-dir>

That tree is not stock 4.9:
  * statx is backported, so struct kstat has result_mask and the stat paths
    live in vfs_statx()/vfs_statx_fd() -- there is no vfs_fstat()/vfs_fstatat();
  * parts of the tree are config-conditional (CONFIG_RKP_NS_PROT), and
    newuname()/copy_mnt_ns() carry extra code of their own;
  * `patch` applies a few hunks with fuzz, i.e. in the wrong function, most
    notably the vfs_fstatat() block that ends up in vfs_statx() referring to
    undeclared variables.
All of that is handled here.
"""
import os
import re
import sys

ROOT = sys.argv[1]
failed, warnings = [], []
SUSFS_INCLUDE = "#include <linux/susfs_def.h>\n"
HAS_SUSFS_INCLUDE = re.compile(r'^#include [<"]linux/susfs_def\.h[>"]', re.M)


def rd(p):
    with open(os.path.join(ROOT, p), encoding="utf-8", errors="surrogateescape", newline="") as f:
        return f.read()


def wr(p, t):
    with open(os.path.join(ROOT, p), "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
        f.write(t)


def has_include(text):
    return HAS_SUSFS_INCLUDE.search(text) is not None


def insert_outside_guest(text, pat):
    """Insert `pat` after the last top-level #include, or before the first
    top-level #ifdef when the file has no top-level include at all (kernel
    files put all of theirs inside #ifdef blocks). Never land inside the block
    of another feature, or the susfs code will not compile."""
    lines = text.split("\n")
    last, depth = None, 0
    for i, line in enumerate(lines):
        s = line.strip()
        if s.startswith("#"):
            d = s[1:].strip()
            if d.startswith("if"):
                if depth == 0 and last is None:
                    last = i
                depth += 1
            elif d.startswith("endif"):
                depth -= 1
            elif depth == 0 and (d.startswith("include") or d.startswith("define")
                                 or d.startswith("undef")):
                last = i + 1
            continue
        if not s or s.startswith("//") or s.startswith("/*") or s.startswith("*"):
            continue
        break
    if last is None:
        last = len(lines)
    return "\n".join(lines[:last] + pat.rstrip("\n").split("\n") + lines[last:])


def add_include(text, pat=SUSFS_INCLUDE):
    return text if has_include(text) else insert_outside_guest(text, pat)


def func_span(text, sig_regex):
    """Return (start, body_start, body_end) of the first function matching
    sig_regex. The signature may span several lines."""
    m = re.search(sig_regex, text, re.M)
    if not m:
        raise ValueError("function not found: " + sig_regex)
    brace = text.find("{\n", m.end())
    if brace < 0:
        raise ValueError("open brace not found: " + sig_regex)
    end = text.find("\n}\n", brace)
    if end < 0:
        raise ValueError("end of function not found: " + sig_regex)
    return m.start(), brace + 2, end


def func_body(text, sig_regex):
    s, e, end = func_span(text, sig_regex)
    return text[:e], text[e:end], text[end:]


# ---------------------------------------------------------------- per file
EXEC_INC = "#ifdef CONFIG_KSU_SUSFS\n" + SUSFS_INCLUDE + "#endif\n"
KALLSYMS_INC = ("#ifdef CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS\n" + SUSFS_INCLUDE +
                "#endif /* #ifdef CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS */\n")
NAMEI_INC = ("#if defined(CONFIG_KSU_SUSFS_SUS_PATH) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n"
             + SUSFS_INCLUDE + "#endif\n")
MMU_INC = ("#if defined(CONFIG_KSU_SUSFS_SUS_KSTAT) || defined(CONFIG_KSU_SUSFS_SUS_MAP) || \\\n"
           "\tdefined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n" + SUSFS_INCLUDE + "#endif\n")
NS_INC = "#ifdef CONFIG_KSU_SUSFS\n" + SUSFS_INCLUDE + "#endif\n"

CMD_INC = ("#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG\n"
           "extern struct static_key_false susfs_is_fake_cmdline_or_bootconfig_buffer_set;\n"
           "extern void susfs_spoof_cmdline_or_bootconfig(struct seq_file *m);\n#endif\n")
CMD_HOOK = ("#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG\n"
            "\tif (static_branch_likely(&susfs_is_fake_cmdline_or_bootconfig_buffer_set)) {\n"
            "\t\tsusfs_spoof_cmdline_or_bootconfig(m);\n\t\treturn 0;\n\t}\n#endif\n")

UNAME_INC = ("#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n"
             "extern struct static_key_false susfs_is_uname_spoof_buffer_set;\n"
             "extern void susfs_spoof_uname(struct new_utsname* tmp);\n#endif\n")
UNAME_HOOK = ("#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n"
              "\tif (static_branch_likely(&susfs_is_uname_spoof_buffer_set))\n"
              "\t\tsusfs_spoof_uname(&tmp);\n#endif\n")

NS_HOOK = ("#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
           "\tcopy_flags |= CL_COPY_MNT_NS;\n#endif\n")

STAT_EXTERNS = ('#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n'
                "extern bool susfs_is_inode_sus_kstat(struct inode *inode, bool *out_is_fuse);\n"
                "extern void susfs_sus_kstat_spoof_generic_fillattr(struct inode *inode, struct kstat *stat,\n"
                "\t\t\tu32 result_mask);\n#endif\n\n"
                "#ifdef CONFIG_KSU_SUSFS\n"
                "/*\n"
                " * Declared here rather than next to vfs_fstat()/vfs_fstatat() as\n"
                " * upstream does: this tree has neither function, its stat paths are\n"
                " * vfs_statx() and vfs_statx_fd(), defined above this point.\n"
                " */\n"
                "extern struct static_key_true ksu_is_init_rc_hook_enabled;\n"
                "extern void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr);\n"
                "extern struct static_key_true ksu_su_compat_enabled;\n"
                "extern bool __ksu_is_allow_uid_for_current(uid_t uid);\n"
                "extern int ksu_handle_stat(int *dfd, struct filename **filename, int *flags);\n"
                "#endif\n")

STAT_SUSFS_INC = "#ifdef CONFIG_KSU_SUSFS\n" + SUSFS_INCLUDE + "#include <linux/version.h>\n#endif\n"

# Applied by `patch` with 2 lines of fuzz right after the retry: label of
# vfs_statx(), where fname and flag do not exist. Nothing to port, so drop it.
BAD_STAT_BLOCK = '''#ifdef CONFIG_KSU_SUSFS
	fname = getname_flags(filename, lookup_flags, NULL);

	if (likely(susfs_is_current_proc_no_su()))
		goto orig_flow;

	if (ksu_su_compat_enabled) {
		if (unlikely(__ksu_is_allow_uid_for_current(current_uid().val)))
			ksu_handle_stat(&dfd, &fname, &flag);
	}

orig_flow:
	error = filename_lookup(dfd, fname, lookup_flags, &path, NULL);
	/* no putname(fname) here, filename_lookup() has done it for us already */
#else
	error = user_path_at(dfd, filename, lookup_flags, &path);
#endif
'''

STATX_DECL = '''#ifdef CONFIG_KSU_SUSFS
	struct filename *fname = NULL;
#endif
'''

STATX_BLOCK = '''#ifdef CONFIG_KSU_SUSFS
	/*
	 * Ported from the vfs_fstatat() hunk of the upstream patch. The su
	 * compat rename must happen on a struct filename, and filename_lookup()
	 * takes ownership of it, so getname_flags() is used here as in
	 * do_sys_open()/faccessat().
	 */
	fname = getname_flags(filename, lookup_flags, NULL);

	if (likely(susfs_is_current_proc_no_su()))
		goto orig_flow;

	if (static_branch_unlikely(&ksu_su_compat_enabled) &&
	    unlikely(__ksu_is_allow_uid_for_current(current_uid().val)))
		ksu_handle_stat(&dfd, &fname, &flags);

orig_flow:
	error = filename_lookup(dfd, fname, lookup_flags, &path, NULL);
	/* no putname() here, filename_lookup() has done it for us already */
#else
	error = user_path_at(dfd, filename, lookup_flags, &path);
#endif
'''

STATX_FD_HOOK = '''#ifdef CONFIG_KSU_SUSFS
		if (static_branch_unlikely(&ksu_is_init_rc_hook_enabled))
			ksu_handle_vfs_fstat(fd, &stat->size);
#endif
'''

KSTAT_MARK = '''#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
	if (susfs_is_current_app_uid()) {
		bool is_fuse = false;

		/* Picked up by susfs_sus_kstat_spoof_generic_fillattr() below, and
		 * handed to userspace as stx_mask by cp_statx(). */
		if (susfs_is_inode_sus_kstat(inode, &is_fuse))
			stat->result_mask |= is_fuse ? STATX_SUS_KSTAT_FUSE : STATX_SUS_KSTAT;
	}
#endif
'''

SPOOF_TAIL = '''#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
	/*
	 * 4.9's getattr hook gets no request_mask, hence the marker set in
	 * vfs_getattr_nosec() decides what to spoof.
	 */
	if (stat->result_mask & (STATX_SUS_KSTAT | STATX_SUS_KSTAT_FUSE))
		susfs_sus_kstat_spoof_generic_fillattr(inode, stat,
				(stat->result_mask & STATX_SUS_KSTAT_FUSE) ?
				STATX_SUS_KSTAT_FUSE : STATX_SUS_KSTAT);
#endif
'''


def namespace_c(t):
    inc = (NS_INC + "\n"
           "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
           "extern bool susfs_is_current_ksu_domain(void);\n"
           "extern struct static_key_true susfs_is_sdcard_android_data_not_decrypted;\n#endif\n")
    if not has_include(t) or "susfs_is_current_ksu_domain(void);" not in t:
        t = insert_outside_guest(t, inc)
    if "copy_flags |= CL_COPY_MNT_NS;" not in t:
        head, body, tail = func_body(t, r"^struct mnt_namespace \*copy_mnt_ns\(")
        # after the last "copy_flags ...;" line, i.e. before the #ifdef that
        # picks the copy_tree() flavour (CONFIG_RKP_NS_PROT)
        pos = None
        for m in re.finditer(r"^\tcopy_flags [^;\n]*;\n", body, re.M):
            pos = m.end()
        if pos is None:
            raise ValueError("no 'copy_flags ...;' in copy_mnt_ns")
        t = head + body[:pos] + NS_HOOK + body[pos:] + tail
    return t


def task_mmu_c(t):
    if "susfs_sus_kstat_spoof_show_map_vma(struct inode" in t:
        return t
    inc = (MMU_INC + "\n"
           "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
           "extern void susfs_sus_kstat_spoof_show_map_vma(struct inode *inode, dev_t *out_dev,\n"
           "\t\t\tunsigned long *out_ino);\n#endif\n"
           "#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n"
           "extern struct srcu_struct susfs_srcu_open_redirect;\n"
           "extern int susfs_open_redirect_spoof_show_map_vma_srcu(struct inode *inode, unsigned long *out_ino,\n"
           "\t\t\tdev_t *out_dev, char **out_spoofed_name);\n#endif\n")
    return insert_outside_guest(t, inc)


def cmdline_c(t):
    if "susfs_spoof_cmdline_or_bootconfig(m)" in t:
        return t
    # no top-level #include in this file, so the externs must not land inside
    # the CONFIG_INITRAMFS_IGNORE_SKIP_FLAG block
    if "susfs_spoof_cmdline_or_bootconfig(struct seq_file" not in t:
        t = insert_outside_guest(t, CMD_INC)
    head, body, tail = func_body(t, r"^static int cmdline_proc_show\(struct seq_file \*m, void \*v\)\n")
    return head + CMD_HOOK + body + tail


def sys_c(t):
    if "susfs_spoof_uname(&tmp)" in t:
        return t
    head, body, tail = func_body(t, r"^SYSCALL_DEFINE1\(newuname,")
    if "susfs_spoof_uname(struct new_utsname" not in head + body:
        head = insert_outside_guest(head, UNAME_INC)
    m = re.search(r"^\tmemcpy\(&tmp,\s*utsname\(\),\s*sizeof\(tmp\)\);\n", body, re.M)
    if not m:
        raise ValueError("memcpy(&tmp, utsname(), ...) not found in newuname")
    # this tree has its own fake-uname block after the memcpy; hook right after
    # the copy so both apply
    body = body[:m.end()] + UNAME_HOOK + body[m.end():]
    return head + body + tail


def stat_c(t):
    # --- hunk 1: includes and externs
    if not has_include(t):
        # susfs_def.h brings in jump_label.h (static_branch_*), rcu.h and the
        # TIF_PROC_* flag definitions used by the ported code below
        t = insert_outside_guest(t, ("" if '#include "internal.h"' in t else '#include "internal.h"\n\n')
                                 + STAT_SUSFS_INC)
    if "susfs_is_inode_sus_kstat(struct inode" not in t:
        t = insert_outside_guest(t, STAT_EXTERNS)

    # --- hunk 5: `patch` fuzzed it into vfs_statx(), drop it; the ported
    # block is (re)inserted below
    if BAD_STAT_BLOCK in t:
        t = t.replace(BAD_STAT_BLOCK, "", 1)
        warnings.append("fs/stat.c: dropped the block `patch` fuzzed into vfs_statx()")

    # --- hunk 2: vfs_getattr_nosec (backported flavour: request_mask/query_flags)
    if "STATX_SUS_KSTAT" not in t:
        head, body, tail = func_body(t, r"^int vfs_getattr_nosec\(")
        stock = "\tgeneric_fillattr(inode, stat);\n\treturn 0;"
        if stock not in body:
            raise ValueError("vfs_getattr_nosec does not look like the backported-statx one")
        # func_body() stops at the closing brace, so no trailing newline here
        body = body.replace(stock, "\tgeneric_fillattr(inode, stat);\n" + SPOOF_TAIL + "\treturn 0;", 1)
        m = re.search(r"^\tif \(inode->i_op->getattr\)\n", body, re.M)
        if not m:
            raise ValueError("no getattr branch in vfs_getattr_nosec")
        body = body[:m.start()] + KSTAT_MARK + body[m.start():]
        t = head + body + tail

    # --- hunks 3+4: the upstream vfs_fstat()/vfs_fstatat() hooks, here in
    # vfs_statx_fd()/vfs_statx()
    head, body, tail = func_body(t, r"^int vfs_statx_fd\(unsigned int fd, struct kstat \*stat,")
    if "ksu_handle_vfs_fstat(fd" not in body:
        m = re.search(r"^\t\terror = vfs_getattr\(&f\.file->f_path, stat,\n[^;]*;\n", body, re.M)
        if not m:
            raise ValueError("vfs_getattr() call not found in vfs_statx_fd")
        body = body[:m.end()] + STATX_FD_HOOK + body[m.end():]
        t = head + body + tail

    head, body, tail = func_body(t, r"^int vfs_statx\(int dfd, const char __user \*filename, int flags,")
    if "struct filename *fname" not in body:
        m = re.search(r"^\t\tlookup_flags \|= LOOKUP_EMPTY;\n", body, re.M)
        if not m:
            raise ValueError("lookup_flags block not found in vfs_statx")
        body = body[:m.end()] + "\n" + STATX_DECL + body[m.end():]
    if "orig_flow" not in body:
        m = re.search(r"^retry:\n", body, re.M)
        if not m:
            raise ValueError("no retry: label in vfs_statx")
        body = body[:m.end()] + STATX_BLOCK + body[m.end():]
    if "ksu_handle_stat(&dfd, &fname, &flag)" in body:
        raise ValueError("vfs_statx still contains the block `patch` fuzzed in")
    if body.count("orig_flow") != 2 or body.count("fname = getname_flags(") != 1 \
            or body.count("error = user_path_at(dfd, filename") != 1:
        raise ValueError("vfs_statx does not look ported (expected one getname_flags, "
                         "two orig_flow labels and one user_path_at)")
    return head + body + tail


JOBS = [
    ("fs/exec.c", lambda t: add_include(t, EXEC_INC)),
    ("kernel/kallsyms.c", lambda t: add_include(t, KALLSYMS_INC)),
    ("fs/namei.c", lambda t: add_include(t, NAMEI_INC)),
    ("fs/namespace.c", namespace_c),
    ("fs/proc/task_mmu.c", task_mmu_c),
    ("fs/proc/cmdline.c", cmdline_c),
    ("kernel/sys.c", sys_c),
    ("fs/stat.c", stat_c),
]

for path, fn in JOBS:
    try:
        old = rd(path)
        new = fn(old)
        if new != old:
            wr(path, new)
            print("[fix] ported %s" % path)
        else:
            print("[fix] %s already OK" % path)
        again = fn(new)
        if again != new:
            raise ValueError("not idempotent")
        for ext in (".rej", ".orig"):
            try:
                os.remove(os.path.join(ROOT, path + ext))
            except FileNotFoundError:
                pass
    except Exception as exc:  # noqa: BLE001
        failed.append("%s: %s" % (path, exc))

for w in warnings:
    print("[fix] WARNING " + w)
if failed:
    for f in failed:
        print("[fix] FAILED " + f)
    sys.exit(1)
