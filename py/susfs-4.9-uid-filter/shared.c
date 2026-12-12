/* Helpers shared by the sus_path and the getpriority uid filters. They map
 * package names to uids, which both filters need and which cannot live
 * behind the CONFIG_KSU_SUSFS_SUS_PATH gate only. */
#if defined(CONFIG_KSU_SUSFS_SUS_PATH) || defined(CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER)
static bool susfs_is_valid_app_name(const char *app_name) {
	const char *p = app_name;
	size_t len = strlen(app_name);

	if (len == 0 || len > 255)
		return false;

	/* reject relative paths, they would allow path traversal */
	if (!strcmp(app_name, ".") || !strcmp(app_name, ".."))
		return false;

	for (; *p != '\0'; p++) {
		if ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
			(*p >= '0' && *p <= '9') || *p == '.' || *p == '_')
			continue;
		return false;
	}

	return true;
}

/* Resolves the uid of a package from /data/system/packages.list.
 * Returns 0 on success, a negative errno otherwise. */
static int susfs_resolve_app_uid(const char *app_name, uid_t *uid) {
	struct file *fp = NULL;
	char *buf = NULL;
	char *line = NULL, *tmp = NULL, *p = NULL;
	char *pkg_name = NULL, *uid_str = NULL;
	loff_t pos = 0;
	size_t size = 0;
	unsigned long val = 0;
	int ret = -ENOENT;

	if (!app_name || !*app_name || !uid)
		return -EINVAL;

	if (!susfs_is_valid_app_name(app_name))
		return -EINVAL;

	fp = filp_open("/data/system/packages.list", O_RDONLY | O_NOATIME, 0);
	if (IS_ERR(fp)) {
		ret = PTR_ERR(fp);
		SUSFS_LOGE("failed to open /data/system/packages.list: %d\n", ret);
		return ret;
	}

	size = i_size_read(file_inode(fp));
	if (size == 0 || size > (4 * 1024 * 1024)) {
		filp_close(fp, NULL);
		return -EFBIG;
	}

	buf = vmalloc(size + 1);
	if (!buf) {
		filp_close(fp, NULL);
		return -ENOMEM;
	}
	buf[size] = '\0';

	/* kernel 4.9 argument order: (file, offset, addr, count) */
	ret = kernel_read(fp, pos, buf, size);
	filp_close(fp, NULL);
	if (ret != (int)size) {
		vfree(buf);
		return -EIO;
	}
	ret = -ENOENT;

	line = buf;
	while (line && *line) {
		p = strchr(line, '\n');
		if (p) {
			*p = '\0';
			tmp = p + 1;
		} else {
			tmp = NULL;
		}

		if (*line == '\0' || *line == '\r') {
			line = tmp;
			continue;
		}

		/* packages.list format: <package> <uid> <gid> ... */
		pkg_name = strsep(&line, " \t");
		if (!pkg_name || *pkg_name == '\0') {
			line = tmp;
			continue;
		}

		uid_str = strsep(&line, " \t");
		if (!uid_str || *uid_str == '\0') {
			line = tmp;
			continue;
		}

		if (!strcmp(pkg_name, app_name)) {
			if (kstrtoul(uid_str, 10, &val)) {
				ret = -EINVAL;
				break;
			}

			*uid = (uid_t)val % 100000;
			ret = 0;

			if (*uid < SUSFS_UID_FILTER_MIN_UID || *uid > SUSFS_UID_FILTER_MAX_UID)
				ret = -EINVAL;
			break;
		}

		line = tmp;
	}

	vfree(buf);
	return ret;
}

/* Parses the comma separated package names, resolves their uids and maps them
 * into the bitmap. The string is modified while parsing. Uninstalled apps are
 * skipped when skip_failed is true. */
static int susfs_parse_app_names(char *app_str, unsigned long *bits, bool skip_failed) {
	char *token = NULL;
	char *saveptr = app_str;
	uid_t uid = 0;
	int ret = 0;

	while ((token = strsep(&saveptr, ",")) != NULL) {
		token = strim(token);
		if (*token == '\0')
			continue;	/* tolerates "com.foo,,com.bar" */

		if (!susfs_is_valid_app_name(token)) {
			SUSFS_LOGE("invalid app name '%s'\n", token);
			return -EINVAL;
		}

		ret = susfs_resolve_app_uid(token, &uid);
		if (ret) {
			if (skip_failed)
				continue;
			return ret;
		}

		if (uid < SUSFS_UID_FILTER_MIN_UID || uid > SUSFS_UID_FILTER_MAX_UID) {
			SUSFS_LOGE("the uid %u of the app '%s' is out of the range [%d, %d]\n",
					uid, token, SUSFS_UID_FILTER_MIN_UID,
					SUSFS_UID_FILTER_MAX_UID);
			if (!skip_failed)
				return -EINVAL;
			continue;
		}

		set_bit(uid - SUSFS_UID_FILTER_MIN_UID, bits);
	}
	return 0;
}
#endif // #if defined(CONFIG_KSU_SUSFS_SUS_PATH) || defined(CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER)
