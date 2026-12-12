
/* The uids hidden from unprivileged apps abusing getpriority/setpriority and
 * ioprio_get/ioprio_set to enumerate existing uids. */
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
struct susfs_priority_uid_filter_bitmap {
	struct rcu_head                 rcu;
	unsigned long                   bits[SUSFS_UID_FILTER_BITMAP_LEN];
};

static struct susfs_priority_uid_filter_bitmap __rcu *priority_uid_filter_bitmap;
static DEFINE_MUTEX(susfs_mutex_lock_priority_uid_filter);
static char *susfs_priority_app_strings = NULL;
static atomic_t susfs_priority_app_strings_running = ATOMIC_INIT(0);

void susfs_set_priority_uid_filter(void __user **user_info) {
	struct st_susfs_priority_uid_filter *info = NULL;
	struct susfs_priority_uid_filter_bitmap *new_bitmap = NULL;
	struct susfs_priority_uid_filter_bitmap *old_bitmap = NULL;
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

	if (copy_from_user(info, (struct st_susfs_priority_uid_filter __user *)*user_info, sizeof(*info))) {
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
		SUSFS_LOGI("renewing the priority uid filter\n");
	err = susfs_parse_app_names(info->app_strings, new_bitmap->bits, true);

	susfs_restore_creds(orig_cred);
	orig_cred = NULL;

	if (err)
		goto out_free_new_bitmap;

	mutex_lock(&susfs_mutex_lock_priority_uid_filter);
	old_bitmap = rcu_dereference_protected(priority_uid_filter_bitmap,
			lockdep_is_held(&susfs_mutex_lock_priority_uid_filter));
	rcu_assign_pointer(priority_uid_filter_bitmap, new_bitmap);
	new_bitmap = NULL;
	kvfree(susfs_priority_app_strings);
	susfs_priority_app_strings = new_app_strings;
	new_app_strings = NULL;
	is_uid_filter_set_before = true;
	mutex_unlock(&susfs_mutex_lock_priority_uid_filter);
	synchronize_rcu();
	kfree_rcu(old_bitmap, rcu);

	SUSFS_LOGI("the priority uid filter is set\n");
	err = 0;

out_free_new_bitmap:
	if (new_bitmap)
		kfree(new_bitmap);
out_free_new_app_strings:
	if (new_app_strings)
		kvfree(new_app_strings);
out_copy_to_user:
	if (copy_to_user(&((struct st_susfs_priority_uid_filter __user *)*user_info)->err, &err, sizeof(err)))
		err = -EFAULT;
	SUSFS_LOGI("CMD_SUSFS_SET_PRIORITY_UID_FILTER -> ret: %d\n", err);
	if (info)
		kvfree(info);
}

static int susfs_priority_app_strings_worker(void *data) {
	struct susfs_priority_uid_filter_bitmap *new_bitmap = NULL;
	struct susfs_priority_uid_filter_bitmap *old_bitmap = NULL;
	struct cred *orig_cred = NULL;
	char *app_strings = NULL;
	size_t app_str_len = 0;
	int ret = 0;

	orig_cred = susfs_switch_to_ksu_domain();
	if (!orig_cred)
		goto out;

	mutex_lock(&susfs_mutex_lock_priority_uid_filter);
	if (susfs_priority_app_strings) {
		app_str_len = strlen(susfs_priority_app_strings);
		app_strings = kvzalloc(app_str_len + 1, GFP_KERNEL);
		if (app_strings)
			memcpy(app_strings, susfs_priority_app_strings, app_str_len + 1);
	}
	mutex_unlock(&susfs_mutex_lock_priority_uid_filter);

	if (!app_strings)
		goto out_restore_creds;

	new_bitmap = kzalloc(sizeof(*new_bitmap), GFP_KERNEL);
	if (!new_bitmap)
		goto out_restore_creds;

	ret = susfs_parse_app_names(app_strings, new_bitmap->bits, true);
	if (ret)
		goto out_restore_creds;

	mutex_lock(&susfs_mutex_lock_priority_uid_filter);
	old_bitmap = rcu_dereference_protected(priority_uid_filter_bitmap,
			lockdep_is_held(&susfs_mutex_lock_priority_uid_filter));
	rcu_assign_pointer(priority_uid_filter_bitmap, new_bitmap);
	new_bitmap = NULL;
	mutex_unlock(&susfs_mutex_lock_priority_uid_filter);
	synchronize_rcu();
	kfree_rcu(old_bitmap, rcu);

	SUSFS_LOGI("the uids of the priority uid filter are resolved again\n");

out_restore_creds:
	susfs_restore_creds(orig_cred);
out:
	if (new_bitmap)
		kfree(new_bitmap);
	if (app_strings)
		kvfree(app_strings);
	atomic_set(&susfs_priority_app_strings_running, 0);
	return ret;
}

void susfs_parse_priority_app_strings(void) {
	if (atomic_cmpxchg(&susfs_priority_app_strings_running, 0, 1))
		return;

	if (IS_ERR(kthread_run(susfs_priority_app_strings_worker, NULL, "susfs_gpsp_appstr"))) {
		atomic_set(&susfs_priority_app_strings_running, 0);
		SUSFS_LOGE("failed to create the thread susfs_priority_app_strings\n");
	}
}

/* Called from getpriority/setpriority and ioprio_*, with RCU already held. */
bool susfs_is_priority_uid_filtered(uid_t uid) {
	struct susfs_priority_uid_filter_bitmap *bitmap;
	uid_t app_id = uid % 100000;

	if (app_id < SUSFS_UID_FILTER_MIN_UID || app_id > SUSFS_UID_FILTER_MAX_UID)
		return false;

	bitmap = rcu_dereference(priority_uid_filter_bitmap);
	if (likely(bitmap)) {
		if (test_bit(app_id - SUSFS_UID_FILTER_MIN_UID, bitmap->bits))
			return true;
	}

	return false;
}
#endif // #ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
