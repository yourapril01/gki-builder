
#if defined(CONFIG_KSU_SUSFS_SUS_PATH) || defined(CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER)
/* Switches the selinux domain of the current process to the KernelSU one, so
 * that /data/system/packages.list stays readable despite the selinux
 * restrictions. Returns the original creds to restore, NULL on failure. */
static struct cred *susfs_switch_to_ksu_domain(void) {
	struct cred *orig_cred = NULL;
	struct cred *cred = NULL;

	orig_cred = prepare_creds();
	if (!orig_cred) {
		SUSFS_LOGE("failed to prepare creds\n");
		return NULL;
	}

	cred = prepare_creds();
	if (!cred) {
		abort_creds(orig_cred);
		return NULL;
	}

	setup_selinux("u:r:ksu:s0", cred);
	commit_creds(cred);

	if (!susfs_is_current_ksu_domain()) {
		SUSFS_LOGE("domain is not ksu, restoring the original creds\n");
		commit_creds(orig_cred);
		return NULL;
	}

	return orig_cred;
}

static void susfs_restore_creds(struct cred *orig_cred) {
	if (orig_cred)
		commit_creds(orig_cred);
}
#endif // #if defined(CONFIG_KSU_SUSFS_SUS_PATH) || defined(CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER)

void susfs_set_sus_path_uid_filter(void __user **user_info) {
	struct st_susfs_sus_path_uid_filter *info = NULL;
	struct susfs_sus_path_uid_filter_bitmap *new_bitmap = NULL;
	struct susfs_sus_path_uid_filter_bitmap *old_bitmap = NULL;
	char *new_app_strings = NULL;
	struct cred *orig_cred = NULL;
	size_t app_str_len = 0;
	int err = 0;
	static bool is_uid_filter_set_before = false;

	info = kvzalloc(sizeof(*info), GFP_KERNEL);
	if (!info) {
		err = -ENOMEM;
		goto out_copy_to_user;
	}

	if (copy_from_user(info, (struct st_susfs_sus_path_uid_filter __user *)*user_info, sizeof(*info))) {
		err = -EFAULT;
		goto out_copy_to_user;
	}

	if (!memchr(info->app_strings, '\0', sizeof(info->app_strings))) {
		SUSFS_LOGE("the app names string is not null terminated\n");
		err = -EINVAL;
		goto out_copy_to_user;
	}

	if (*info->app_strings == '\0') {
		SUSFS_LOGE("the app names string cannot be empty\n");
		err = -EINVAL;
		goto out_copy_to_user;
	}

	app_str_len = strlen(info->app_strings);

	/* keep the names so the uids can be resolved again later on */
	new_app_strings = kvzalloc(app_str_len + 1, GFP_KERNEL);
	if (!new_app_strings) {
		err = -ENOMEM;
		goto out_copy_to_user;
	}
	memcpy(new_app_strings, info->app_strings, app_str_len + 1);

	new_bitmap = kzalloc(sizeof(*new_bitmap), GFP_KERNEL);
	if (!new_bitmap) {
		err = -ENOMEM;
		goto out_free_new_app_strings;
	}

	orig_cred = susfs_switch_to_ksu_domain();
	if (!orig_cred) {
		err = -EINVAL;
		goto out_free_new_bitmap;
	}

	if (is_uid_filter_set_before)
		SUSFS_LOGI("renewing the sus path uid filter\n");
	err = susfs_parse_app_names(info->app_strings, new_bitmap->bits, true);

	susfs_restore_creds(orig_cred);
	orig_cred = NULL;

	if (err)
		goto out_free_new_bitmap;

	/* Readers are RCU protected and writers serialized by the mutex, so a
	 * reader never sees a half-built or freed bitmap. */
	mutex_lock(&susfs_mutex_lock_sus_path_uid_filter);
	old_bitmap = rcu_dereference_protected(sus_path_uid_filter_bitmap,
			lockdep_is_held(&susfs_mutex_lock_sus_path_uid_filter));
	rcu_assign_pointer(sus_path_uid_filter_bitmap, new_bitmap);
	new_bitmap = NULL;
	kvfree(susfs_sus_path_app_strings);
	susfs_sus_path_app_strings = new_app_strings;
	new_app_strings = NULL;
	is_uid_filter_set_before = true;
	mutex_unlock(&susfs_mutex_lock_sus_path_uid_filter);
	synchronize_rcu();
	kfree_rcu(old_bitmap, rcu);

	SUSFS_LOGI("the sus path uid filter is set\n");
	err = 0;

out_free_new_bitmap:
	if (new_bitmap)
		kfree(new_bitmap);
out_free_new_app_strings:
	if (new_app_strings)
		kvfree(new_app_strings);
out_copy_to_user:
	if (copy_to_user(&((struct st_susfs_sus_path_uid_filter __user *)*user_info)->err, &err, sizeof(err)))
		err = -EFAULT;
	SUSFS_LOGI("CMD_SUSFS_SET_SUS_PATH_UID_FILTER -> ret: %d\n", err);
	if (info)
		kvfree(info);
}

/* Resolves the stored package names again in a separate thread, because
 * resolving them needs the KernelSU selinux domain, which must not be applied
 * to the calling process. */
static int susfs_sus_path_app_strings_worker(void *data) {
	struct susfs_sus_path_uid_filter_bitmap *new_bitmap = NULL;
	struct susfs_sus_path_uid_filter_bitmap *old_bitmap = NULL;
	struct cred *orig_cred = NULL;
	char *app_strings = NULL;
	size_t app_str_len = 0;
	int ret = 0;

	orig_cred = susfs_switch_to_ksu_domain();
	if (!orig_cred)
		goto out;

	mutex_lock(&susfs_mutex_lock_sus_path_uid_filter);
	if (susfs_sus_path_app_strings) {
		app_str_len = strlen(susfs_sus_path_app_strings);
		app_strings = kvzalloc(app_str_len + 1, GFP_KERNEL);
		if (app_strings)
			memcpy(app_strings, susfs_sus_path_app_strings, app_str_len + 1);
	}
	mutex_unlock(&susfs_mutex_lock_sus_path_uid_filter);

	if (!app_strings)
		goto out_restore_creds;

	new_bitmap = kzalloc(sizeof(*new_bitmap), GFP_KERNEL);
	if (!new_bitmap)
		goto out_restore_creds;

	ret = susfs_parse_app_names(app_strings, new_bitmap->bits, true);
	if (ret)
		goto out_restore_creds;

	mutex_lock(&susfs_mutex_lock_sus_path_uid_filter);
	old_bitmap = rcu_dereference_protected(sus_path_uid_filter_bitmap,
			lockdep_is_held(&susfs_mutex_lock_sus_path_uid_filter));
	rcu_assign_pointer(sus_path_uid_filter_bitmap, new_bitmap);
	new_bitmap = NULL;
	mutex_unlock(&susfs_mutex_lock_sus_path_uid_filter);
	synchronize_rcu();
	kfree_rcu(old_bitmap, rcu);

	SUSFS_LOGI("the uids of the sus path uid filter are resolved again\n");

out_restore_creds:
	susfs_restore_creds(orig_cred);
out:
	if (new_bitmap)
		kfree(new_bitmap);
	if (app_strings)
		kvfree(app_strings);
	atomic_set(&susfs_sus_path_app_strings_running, 0);
	return ret;
}

void susfs_parse_sus_path_app_strings(void) {
	if (atomic_cmpxchg(&susfs_sus_path_app_strings_running, 0, 1))
		return;

	if (IS_ERR(kthread_run(susfs_sus_path_app_strings_worker, NULL, "susfs_spuid_appstr"))) {
		atomic_set(&susfs_sus_path_app_strings_running, 0);
		SUSFS_LOGE("failed to create the thread susfs_sus_path_app_strings\n");
	}
}

/* Called from the sus_path lookup path. Returns true when the uid has to see
 * the added sus paths, i.e. it is in the filter list. */
bool susfs_is_uid_allowed_for_sus_path(uid_t uid) {
	struct susfs_sus_path_uid_filter_bitmap *bitmap;

	if (uid >= 90000)
		return false;

	if (uid < SUSFS_UID_FILTER_MIN_UID || uid > SUSFS_UID_FILTER_MAX_UID)
		return false;

	rcu_read_lock();
	bitmap = rcu_dereference(sus_path_uid_filter_bitmap);
	if (likely(bitmap)) {
		if (test_bit(uid - SUSFS_UID_FILTER_MIN_UID, bitmap->bits)) {
			rcu_read_unlock();
			return true;
		}
	}
	rcu_read_unlock();

	return false;
}
