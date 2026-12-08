#!/usr/bin/env python3
"""Port the hunks of 50_add_susfs_in_kernel-4.9.patch that `patch` rejects on
the exynos9810 tree. Anchors on function names, not line context, and is
idempotent. Usage: susfs-4.9-fix.py <kernel-source-dir>
"""
import os
import re
import sys

ROOT = sys.argv[1]
failed, warnings = [], []


def rd(p):
    with open(os.path.join(ROOT, p), encoding="utf-8", errors="surrogateescape", newline="") as f:
        return f.read()


def wr(p, t):
    with open(os.path.join(ROOT, p), "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
        f.write(t)


def add_after_includes(text, block):
    """Insert block after the last top-level (not inside #if) #include of the header region."""
    lines = text.split("\n")
    depth, in_comment, last = 0, False, -1
    for i, raw in enumerate(lines):
        s = raw.strip()
        if in_comment:
            if "*/" in s:
                in_comment = False
            continue
        if s.startswith("/*"):
            in_comment = "*/" not in s
            continue
        if not s or s.startswith("//"):
            continue
        if s.startswith("#"):
            d = s[1:].strip()
            if d.startswith("if"):
                depth += 1
            elif d.startswith("endif"):
                depth -= 1
            elif d.startswith("include") and depth == 0:
                last = i
            continue
        break  # first real code line ends the header region
    if last < 0:
        raise ValueError("no top-level #include found")
    lines[last + 1:last + 1] = [""] + block.rstrip("\n").split("\n")
    return "\n".join(lines)


def func_span(text, sig_regex):
    m = re.search(sig_regex, text, re.M)
    if not m:
        raise ValueError("function not found: " + sig_regex)
    end = text.find("\n}\n", m.end())
    if end < 0:
        raise ValueError("end of function not found: " + sig_regex)
    return m.start(), m.end(), end


# ---------------------------------------------------------------- per file
def simple_include(block):
    def fn(t):
        return t if block.split("\n")[1] in t and block in t else add_after_includes(t, block)
    return fn


EXEC_INC = "#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs_def.h>\n#endif\n"
KALLSYMS_INC = ("#ifdef CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS\n#include <linux/susfs_def.h>\n"
                "#endif /* #ifdef CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS */\n")
NAMEI_INC = ("#if defined(CONFIG_KSU_SUSFS_SUS_PATH) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n"
             "#include <linux/susfs_def.h>\n#endif\n")


def namespace_c(t):
    inc = ("#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs_def.h>\n#endif\n\n"
           "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
           "extern bool susfs_is_current_ksu_domain(void);\n"
           "extern struct static_key_true susfs_is_sdcard_android_data_not_decrypted;\n#endif\n")
    if "susfs_is_current_ksu_domain(void);" not in t or "linux/susfs_def.h" not in t:
        t = add_after_includes(t, inc)
    if "copy_flags |= CL_COPY_MNT_NS;" not in t:
        pat = re.compile(r"^(\s*)new\s*=\s*copy_tree\(old,\s*old->mnt\.mnt_root,\s*copy_flags\);", re.M)
        ms = pat.findall(t)
        if len(ms) != 1:
            raise ValueError("copy_tree(..., copy_flags) in copy_mnt_ns: %d matches" % len(ms))
        t = pat.sub(lambda m: "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n\tcopy_flags |= CL_COPY_MNT_NS;\n#endif\n" + m.group(0), t, 1)
    return t


def task_mmu_c(t):
    if "susfs_sus_kstat_spoof_show_map_vma(struct inode" in t:
        return t
    inc = ("#if defined(CONFIG_KSU_SUSFS_SUS_KSTAT) || defined(CONFIG_KSU_SUSFS_SUS_MAP) || \\\n"
           "\tdefined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n#include <linux/susfs_def.h>\n#endif\n\n"
           "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
           "extern void susfs_sus_kstat_spoof_show_map_vma(struct inode *inode, dev_t *out_dev,\n"
           "\t\t\tunsigned long *out_ino);\n#endif\n"
           "#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n"
           "extern struct srcu_struct susfs_srcu_open_redirect;\n"
           "extern int susfs_open_redirect_spoof_show_map_vma_srcu(struct inode *inode, unsigned long *out_ino,\n"
           "\t\t\tdev_t *out_dev, char **out_spoofed_name);\n#endif\n")
    return add_after_includes(t, inc)


def cmdline_c(t):
    if "susfs_spoof_cmdline_or_bootconfig(m)" in t:
        return t
    ext = ("#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG\n"
           "extern struct static_key_false susfs_is_fake_cmdline_or_bootconfig_buffer_set;\n"
           "extern void susfs_spoof_cmdline_or_bootconfig(struct seq_file *m);\n#endif\n")
    t = add_after_includes(t, ext)
    m = re.search(r"static int cmdline_proc_show\(struct seq_file \*m, void \*v\)\s*\{\n", t)
    if not m:
        raise ValueError("cmdline_proc_show not found")
    hook = ("#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG\n"
            "\tif (static_branch_likely(&susfs_is_fake_cmdline_or_bootconfig_buffer_set)) {\n"
            "\t\tsusfs_spoof_cmdline_or_bootconfig(m);\n\t\treturn 0;\n\t}\n#endif\n")
    return t[:m.end()] + hook + t[m.end():]


def sys_c(t):
    if "susfs_spoof_uname(&tmp)" in t:
        return t
    m = re.search(r"^SYSCALL_DEFINE1\(newuname,", t, re.M)
    if not m:
        raise ValueError("SYSCALL_DEFINE1(newuname) not found")
    ext = ("#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n"
           "extern struct static_key_false susfs_is_uname_spoof_buffer_set;\n"
           "extern void susfs_spoof_uname(struct new_utsname* tmp);\n#endif\n")
    t = t[:m.start()] + ext + t[m.start():]
    m2 = re.compile(r"memcpy\(&tmp,\s*utsname\(\),\s*sizeof\(tmp\)\);\n").search(t, m.start() + len(ext))
    if not m2:
        raise ValueError("memcpy(&tmp, utsname(), ...) not found in newuname")
    hook = ("#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n"
            "\tif (static_branch_likely(&susfs_is_uname_spoof_buffer_set))\n"
            "\t\tsusfs_spoof_uname(&tmp);\n#endif\n")
    return t[:m2.end()] + hook + t[m2.end():]


STAT_INC = r'''#include "internal.h"

#ifdef CONFIG_KSU_SUSFS
#include <linux/susfs_def.h>
#include <linux/version.h>
#endif

#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
extern bool susfs_is_inode_sus_kstat(struct inode *inode, bool *out_is_fuse);
extern void susfs_sus_kstat_spoof_generic_fillattr(struct inode *inode, struct kstat *stat,
			u32 result_mask);
#endif
'''

KSTAT_BODY = '''#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
	/*
	 * Kernel 4.9 has no statx and therefore no kstat->result_mask, so the
	 * STATX_SUS_KSTAT[_FUSE] marker upstream stores there is kept in a
	 * local instead.
	 */
	u32 susfs_result_mask = 0;
	int err;

	if (susfs_is_current_app_uid()) {
		bool is_fuse = false;

		if (susfs_is_inode_sus_kstat(inode, &is_fuse))
			susfs_result_mask = is_fuse ? STATX_SUS_KSTAT_FUSE : STATX_SUS_KSTAT;
	}

	if (inode->i_op->getattr) {
		err = inode->i_op->getattr(path->mnt, path->dentry, stat);
		if (!err && susfs_result_mask)
			susfs_sus_kstat_spoof_generic_fillattr(inode, stat, susfs_result_mask);
		return err;
	}

	generic_fillattr(inode, stat);
	if (susfs_result_mask)
		susfs_sus_kstat_spoof_generic_fillattr(inode, stat, susfs_result_mask);
	return 0;
#else
'''

FSTAT_EXT = '''#ifdef CONFIG_KSU_SUSFS
extern struct static_key_true ksu_is_init_rc_hook_enabled;
extern void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr);
#endif

'''

FSTATAT_EXT = '''#ifdef CONFIG_KSU_SUSFS
extern bool ksu_su_compat_enabled __read_mostly;
extern bool __ksu_is_allow_uid_for_current(uid_t uid);
extern int ksu_handle_stat(int *dfd, struct filename **filename, int *flags);
#endif

'''

FSTAT_HOOK = '''#ifdef CONFIG_KSU_SUSFS
		if (static_branch_unlikely(&ksu_is_init_rc_hook_enabled))
			ksu_handle_vfs_fstat(fd, &stat->size);
#endif
'''


def stat_c(t):
    # hunk 1: includes + externs
    if "susfs_is_inode_sus_kstat(struct inode" not in t:
        t = add_after_includes(t, STAT_INC)

    # hunk 2: vfs_getattr_nosec (optional feature: warn instead of fail)
    if "susfs_result_mask" not in t:
        pat = re.compile(
            r"(int vfs_getattr_nosec\(struct path \*path, struct kstat \*stat\)\s*\{\s*"
            r"struct inode \*inode = d_backing_inode\(path->dentry\);\n)(\s*"
            r"if \(inode->i_op->getattr\)\s*return inode->i_op->getattr\(path->mnt, path->dentry, stat\);\s*"
            r"generic_fillattr\(inode, stat\);\s*return 0;\n)\}")
        if pat.search(t):
            t = pat.sub(lambda m: m.group(1) + KSTAT_BODY + m.group(2).lstrip("\n").rstrip("\n") + "\n#endif\n}", t, 1)
        else:
            s, e, end = func_span(t, r"^int vfs_getattr_nosec\(.*\)\n")
            warnings.append("fs/stat.c: vfs_getattr_nosec differs from stock 4.9, SUS_KSTAT spoof NOT applied.\n"
                            "---- current function ----\n" + t[s:end + 3])

    # hunk 3+4: vfs_fstat hook (required by BakaSU's inline_hook_check)
    if "ksu_handle_vfs_fstat(fd, &stat->size)" not in t:
        s, e, end = func_span(t, r"^int vfs_fstat\(unsigned int fd, struct kstat \*stat\)\n")
        body = t[e:end]
        m = re.search(r"\n(\s*)error\s*=\s*vfs_getattr\([^;]*\);\n", body)
        if not m:
            raise ValueError("'error = vfs_getattr(...)' not found in vfs_fstat")
        pos = e + m.end()
        t = t[:pos] + FSTAT_HOOK + t[pos:]
        s = re.search(r"^int vfs_fstat\(unsigned int fd, struct kstat \*stat\)\n", t, re.M).start()
        t = t[:s] + FSTAT_EXT + t[s:]

    # hunk 4 (rest): vfs_fstatat externs + fname declaration
    if "ksu_handle_stat(int *dfd" not in t:
        m = re.search(r"^int vfs_fstatat\(", t, re.M)
        if not m:
            raise ValueError("vfs_fstatat not found")
        t = t[:m.start()] + FSTATAT_EXT + t[m.start():]
    s, e, end = func_span(t, r"^int vfs_fstatat\(.*(?:\n[^\n{]*)*?\)\n\{\n")
    fn_body = t[e:end]
    if "struct filename *fname" not in fn_body:
        m = re.search(r"\n(\s*unsigned int lookup_flags = 0;\n)", fn_body)
        if not m:
            raise ValueError("'unsigned int lookup_flags = 0;' not found in vfs_fstatat")
        pos = e + m.end()
        t = t[:pos] + "#ifdef CONFIG_KSU_SUSFS\n\tstruct filename *fname = NULL;\n#endif\n" + t[pos:]
    return t


JOBS = [
    ("fs/exec.c", simple_include(EXEC_INC)),
    ("kernel/kallsyms.c", simple_include(KALLSYMS_INC)),
    ("fs/namei.c", simple_include(NAMEI_INC)),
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
