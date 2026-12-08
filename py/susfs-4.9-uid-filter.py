#!/usr/bin/env python3
"""Backport the SuSFS v2.4.0 UID-filter commands onto the v2.3.0 4.9 sources.

BakaSU's driver (supercall/dispatch.c) is written against susfs v2.4.0: it
dispatches CMD_SUSFS_SET_SUS_PATH_UID_FILTER and
CMD_SUSFS_SET_PRIORITY_UID_FILTER, and calls susfs_parse_*_app_strings() from
its throne tracker. The 4.9 kernel patches this build uses are v2.3.0, which
has neither. No v2.4.x 4.9 source exists, so the feature is ported here.

Additive and idempotent. Usage: susfs-4.9-uid-filter.py <kernel-source-dir>
"""
import os
import sys

ROOT = sys.argv[1]
# the C blocks live next to this script: py/susfs-4.9-uid-filter/
HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "susfs-4.9-uid-filter")


def rd(p):
    with open(os.path.join(ROOT, p), encoding="utf-8", errors="surrogateescape", newline="") as f:
        return f.read()


def wr(p, t):
    with open(os.path.join(ROOT, p), "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
        f.write(t)


def block(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return f.read()


def insert_before(text, anchor, new):
    i = text.index(anchor)
    return text[:i] + new + text[i:]


def insert_after(text, anchor, new):
    i = text.index(anchor) + len(anchor)
    return text[:i] + new + text[i:]


changes = []


def apply(path, fn):
    old = rd(path)
    new = fn(old)
    if new != old:
        wr(path, new)
        changes.append(path)


# ---------------------------------------------------------------- susfs_def.h
def def_h(t):
    if "CMD_SUSFS_SET_SUS_PATH_UID_FILTER" not in t:
        t = insert_after(t, "#define CMD_SUSFS_ADD_SUS_PATH_LOOP 0x55553",
                         "\n#define CMD_SUSFS_SET_SUS_PATH_UID_FILTER 0x55554")
    if "CMD_SUSFS_SET_PRIORITY_UID_FILTER" not in t:
        t = insert_after(t, "#define CMD_SUSFS_ADD_SUS_MAP 0x60020",
                         "\n#define CMD_SUSFS_SET_PRIORITY_UID_FILTER 0x60030")
    if "SUSFS_APP_STR_BUF_SIZE" not in t:
        # anchor on the bare define: the 4.9 header has a trailing comment on it
        old_line = [l for l in t.split("\n") if l.startswith("#define SUSFS_MAX_LEN_PATHNAME 256")][0]
        t = insert_after(t, old_line,
            "\n#define SUSFS_APP_STR_BUF_SIZE 65535"
            "\n#define SUSFS_UID_FILTER_MIN_UID 10000"
            "\n#define SUSFS_UID_FILTER_MAX_UID 19999"
            "\n#define SUSFS_UID_FILTER_UID_NUM (SUSFS_UID_FILTER_MAX_UID - SUSFS_UID_FILTER_MIN_UID + 1)"
            "\n#define SUSFS_UID_FILTER_BITMAP_LEN BITS_TO_LONGS(SUSFS_UID_FILTER_UID_NUM)")
    # BITS_TO_LONGS comes from linux/bitops.h, which 4.9's linux/bits.h lacks
    if "linux/bitops.h" not in t:
        t = insert_after(t, "#include <linux/bits.h>", "\n#include <linux/bitops.h>")
    return t


# ------------------------------------------------------------------ susfs.h
def susfs_h(t):
    if "st_susfs_sus_path_uid_filter" not in t:
        t = insert_after(t, """struct st_susfs_sus_path_list {
	struct list_head                        list;
	struct st_susfs_sus_path                info;
	char                                    target_pathname[SUSFS_MAX_LEN_PATHNAME];
};
""", """
/* sus_path uid filter */
struct st_susfs_sus_path_uid_filter {
	char                                    app_strings[SUSFS_APP_STR_BUF_SIZE];
	int                                     err;
};
""")
    if "st_susfs_priority_uid_filter" not in t:
        # its own config gate, right before the sus_path #endif
        t = insert_before(t, "#endif\n\n/* sus_mount */", """
/* getpriority uid filter */
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
struct st_susfs_priority_uid_filter {
	char                                    app_strings[SUSFS_APP_STR_BUF_SIZE];
	int                                     err;
};
#endif // #ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
""")
    if "susfs_set_sus_path_uid_filter" not in t:
        t = insert_before(t, "void susfs_show_version(void __user **user_info);", """#ifdef CONFIG_KSU_SUSFS_SUS_PATH
void susfs_set_sus_path_uid_filter(void __user **user_info);
void susfs_parse_sus_path_app_strings(void);
bool susfs_is_uid_allowed_for_sus_path(uid_t uid);
#endif
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
void susfs_set_priority_uid_filter(void __user **user_info);
void susfs_parse_priority_app_strings(void);
bool susfs_is_priority_uid_filtered(uid_t uid);
#endif

""")
    return t


# ---------------------------------------------------------------- fs/susfs.c
def susfs_c(t):
    # the new code needs vmalloc/kernel_read/strsep/strim and kgid types
    for inc, after in (("#include <linux/vmalloc.h>", "#include <linux/slab.h>"),
                       ("#include <linux/string.h>", "#include <linux/slab.h>")):
        if inc not in t:
            t = insert_after(t, after, "\n" + inc)
    setter = block("setter.c")
    helpers, rest = setter.split("void susfs_set_sus_path_uid_filter", 1)
    setter_body = "void susfs_set_sus_path_uid_filter" + rest
    setter_fn, reparse = setter_body.split("/* Resolves the stored package names again", 1)
    reparse = "/* Resolves the stored package names again" + reparse
    if "susfs_switch_to_ksu_domain" not in t:
        # after the SUSFS_LOG* macros: these helpers log, and using SUSFS_LOGE
        # before its #define turns it into an implicit function call, which
        # only shows up later as "undefined symbol: SUSFS_LOGE" at link time
        marker = ("#define SUSFS_LOGI(fmt, ...) \n"
                  "#define SUSFS_LOGE(fmt, ...) \n"
                  "#endif\n")
        if marker not in t:
            raise ValueError("SUSFS_LOG* macro block not found in fs/susfs.c")
        t = insert_after(t, marker, helpers)
    if "susfs_sus_path_uid_filter_bitmap" not in t:
        # the bitmap/state belong to sus_path, right after is_i_uid_not_allowed()
        anchor = "static inline bool is_i_uid_not_allowed(uid_t i_uid) {\n\treturn likely(current_uid().val != i_uid);\n}\n"
        t = insert_after(t, anchor, "\n" + block("state.c"))
    if "susfs_parse_app_names" not in t:
        # the name->uid helpers are shared, so they cannot sit behind the
        # CONFIG_KSU_SUSFS_SUS_PATH gate: insert them above the sus_path block
        t = insert_before(t, "/* sus_path */\n#ifdef CONFIG_KSU_SUSFS_SUS_PATH", block("shared.c") + "\n")
    if "susfs_set_sus_path_uid_filter(void __user" not in t:
        # setters go at the end of the sus_path section, indented by one blank line
        anchor = "\n#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH\n\n/* sus_mount */"
        t = insert_before(t, anchor, "\n" + setter_fn.rstrip("\n") + "\n" + reparse.rstrip("\n") + "\n")
    if "susfs_is_priority_uid_filtered" not in t:
        t = insert_before(t, "\n/* susfs avc log spoofing */", block("prio.c") + "\n")
    t = susfs_c_selhide(t)
    # make the sus_path filter effective: v2.4.0 replaced the plain
    # "current uid != inode uid" test with the filter lookup
    if "is_i_uid_not_allowed(inode->i_uid.val)" in t:
        for old, new_ in (
            ("is_i_uid_not_allowed(fi->inode.i_uid.val)",
             "likely(!susfs_is_uid_allowed_for_sus_path(current_uid().val % 100000))"),
            ("is_i_uid_not_allowed(inode->i_uid.val)",
             "likely(!susfs_is_uid_allowed_for_sus_path(current_uid().val % 100000))"),
        ):
            if t.count(old) != 1:
                raise ValueError("expected one occurrence of %s" % old)
            t = t.replace(old, new_)
    return t


def susfs_c_selhide(t):
    """susfs_add_sus_type()/susfs_add_sus_avd_allowed_by_type() are called from
    BakaSU's sepolicy.c under CONFIG_KSU_SUSFS, but v2.3.0's susfs.c never
    defined them (they are v2.4.0 additions)."""
    # the disabled branch of v2.3.0 has no *_RL variants, and the block below
    # logs through them: a missing macro would become another undefined symbol
    if "SUSFS_LOGI_RL" not in t:
        # one variant per branch: landing them after #endif would define them
        # unconditionally as no-ops and silently kill logging
        enabled = ("#define SUSFS_LOGE(fmt, ...) if (static_branch_likely(&susfs_is_log_enabled))"
                   " pr_err(\"susfs:[%u][%d][%s]\" fmt, current_uid().val, current->pid,"
                   " __func__, ##__VA_ARGS__)\n")
        disabled = "#define SUSFS_LOGE(fmt, ...) \n#endif\n"
        if enabled not in t or disabled not in t:
            raise ValueError("SUSFS_LOG* macro block not found in fs/susfs.c")
        t = insert_after(t, enabled,
                         "#define SUSFS_LOGI_RL(fmt, ...) if (static_branch_likely(&susfs_is_log_enabled))"
                         " pr_info_ratelimited(\"susfs:[%u][%d][%s] \" fmt, current_uid().val,"
                         " current->pid, __func__, ##__VA_ARGS__)\n"
                         "#define SUSFS_LOGE_RL(fmt, ...) if (static_branch_likely(&susfs_is_log_enabled))"
                         " pr_err_ratelimited(\"susfs:[%u][%d][%s]\" fmt, current_uid().val,"
                         " current->pid, __func__, ##__VA_ARGS__)\n")
        # the disabled branch's LOGE line ends with a trailing space; insert
        # the no-op _RL macros right after it, still inside the #else branch
        disabled_loge = "#define SUSFS_LOGE(fmt, ...) \n"
        if t.count(disabled_loge) != 1:
            raise ValueError("cannot find the disabled SUSFS_LOGE line")
        t = insert_after(t, disabled_loge, "#define SUSFS_LOGI_RL(fmt, ...) \n"
                                           "#define SUSFS_LOGE_RL(fmt, ...) \n")
    if "susfs_add_sus_type" not in t:
        marker = "#define SUSFS_LOGE_RL(fmt, ...) \n#endif\n"
        if marker not in t:
            raise ValueError("cannot find the end of the SUSFS_LOG* macro block")
        t = insert_after(t, marker, block("selhide.c"))
    return t


# ------------------------------------------------------------- consumers
def sys_c_prio(t):
    if "susfs_is_priority_uid_filtered" in t:
        return t
    ext = ("#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER\n"
           "extern bool susfs_is_priority_uid_filtered(uid_t uid);\n"
           "#endif // #ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER\n")
    # one extern, before setpriority (both syscalls live below it)
    t = insert_before(t, "SYSCALL_DEFINE3(setpriority, int, which, int, who, int, niceval)", ext + "\n")
    guard = ("#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER\n"
             "\t\t\tif (cred->uid.val >= 10000 && susfs_is_priority_uid_filtered(uid.val))\n"
             "\t\t\t\tgoto out_unlock;\n"
             "#endif // #ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER\n")
    pat = "\t\telse if (!uid_eq(uid, cred->uid)) {\n\t\t\tuser = find_user(uid);\n"
    if t.count(pat) != 2:
        raise ValueError("expected 2 PRIO_USER blocks in kernel/sys.c, found %d" % t.count(pat))
    t = t.replace(pat, "\t\telse if (!uid_eq(uid, cred->uid)) {\n" + guard
                  + "\t\t\tuser = find_user(uid);\n")
    return t


def ioprio_c(t):
    if "susfs_is_priority_uid_filtered" in t:
        return t
    ext = ("#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER\n"
           "extern bool susfs_is_priority_uid_filtered(uid_t uid);\n"
           "#endif // #ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER\n")
    t = insert_before(t, "SYSCALL_DEFINE3(ioprio_set, int, which, int, who, int, ioprio)", ext + "\n")
    # ioprio_set: find_user() before "if (!user) break;"
    pat = ("\t\t\tif (!who)\n\t\t\t\tuser = current_user();\n\t\t\telse\n"
           "\t\t\t\tuser = find_user(uid);\n")
    if t.count(pat) != 2:
        raise ValueError("expected 2 IOPRIO_WHO_USER blocks in block/ioprio.c, found %d" % t.count(pat))
    guard = ("\t\t\tif (!who)\n\t\t\t\tuser = current_user();\n\t\t\telse {\n"
             "#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER\n"
             "\t\t\t\tif (current_uid().val >= 10000 && susfs_is_priority_uid_filtered(uid.val))\n"
             "\t\t\t\t\tbreak;\n"
             "#endif // #ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER\n"
             "\t\t\t\tuser = find_user(uid);\n\t\t\t}\n")
    return t.replace(pat, guard)


JOBS = [
    ("include/linux/susfs_def.h", def_h),
    ("include/linux/susfs.h", susfs_h),
    ("fs/susfs.c", susfs_c),
    ("kernel/sys.c", sys_c_prio),
    ("block/ioprio.c", ioprio_c),
]

failed = []
for path, fn in JOBS:
    try:
        apply(path, fn)
    except Exception as exc:  # noqa: BLE001
        failed.append("%s: %s" % (path, exc))

for c in changes:
    print("[uidfilter] patched %s" % c)
if not changes:
    print("[uidfilter] already applied")
if failed:
    for f in failed:
        print("[uidfilter] FAILED " + f)
    sys.exit(1)
