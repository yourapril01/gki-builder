
/* selinux hide */
static DEFINE_MUTEX(susfs_mutex_lock_sus_type);
static DEFINE_HASHTABLE(SUS_TYPE_HLIST, 10);

struct st_susfs_sus_type_hlist {
	struct hlist_node                       node;
	u32                                     type_value;
};

int susfs_add_sus_type(const char *secctx, u32 type_value) {
	struct st_susfs_sus_type_hlist *new_entry = NULL, *tmp_entry = NULL;
	struct hlist_node *tmp_hlist_node = NULL;
	int err = 0;

	mutex_lock(&susfs_mutex_lock_sus_type);
	hash_for_each_possible_safe(SUS_TYPE_HLIST, tmp_entry, tmp_hlist_node, node, type_value) {
		if (tmp_entry->type_value == type_value) {
			SUSFS_LOGE("secctx '%s', type_value '%u', was added before already\n",
				secctx, type_value);
			err = -EINVAL;
			goto unlock;
		}
	}

	new_entry = kzalloc(sizeof(*new_entry), GFP_KERNEL);
	if (!new_entry) {
		err = -ENOMEM;
		goto unlock;
	}

	new_entry->type_value = type_value;
	hash_add_rcu(SUS_TYPE_HLIST, &new_entry->node, type_value);
	SUSFS_LOGI_RL("secctx '%s', type '%u', has been added to SUS_TYPE_HLIST\n",
			secctx, type_value);
unlock:
	mutex_unlock(&susfs_mutex_lock_sus_type);
	return err;
}

bool susfs_is_sus_type_rcu(u32 type_value) {
	struct st_susfs_sus_type_hlist *entry = NULL;

	hash_for_each_possible_rcu(SUS_TYPE_HLIST, entry, node, type_value) {
		if (entry->type_value == type_value)
			return true;
	}
	return false;
}

static DEFINE_MUTEX(susfs_mutex_lock_sus_avd_allowed_hlist);
static DEFINE_HASHTABLE(SUS_AVD_ALLOWED_HLIST, 16);

struct susfs_sus_av_rule {
	struct hlist_node                       node;
	u32                                     s_type;
	u32                                     t_type;
	u32                                     c_type;
	u32                                     orig_avd_allowed;
};

static inline u32 susfs_av_rule_hash(u32 ssid, u32 tsid, u32 tclass) {
	u32 h = ssid ^ rol32(tsid, 13) ^ rol32(tclass, 23);

	h ^= h >> 16;
	h *= 0x85ebca6b;
	h ^= h >> 13;

	return h;
}

int susfs_add_sus_avd_allowed_by_type(u32 s_type, u32 t_type, u32 c_type, u32 orig_avd_allowed) {
	struct susfs_sus_av_rule *entry = NULL, *tmp_entry = NULL;
	struct hlist_node *tmp_hlist_node = NULL;
	u32 key = 0;
	int err = 0;

	mutex_lock(&susfs_mutex_lock_sus_avd_allowed_hlist);

	key = susfs_av_rule_hash(s_type, t_type, c_type);
	hash_for_each_possible_safe(SUS_AVD_ALLOWED_HLIST, tmp_entry, tmp_hlist_node, node, key) {
		if (tmp_entry->s_type == s_type &&
		    tmp_entry->t_type == t_type &&
		    tmp_entry->c_type == c_type) {
			/* never overwrite an existing entry with a new allowed set */
			goto unlock;
		}
	}

	entry = kzalloc(sizeof(*entry), GFP_ATOMIC);
	if (!entry) {
		err = -ENOMEM;
		goto unlock;
	}

	entry->s_type = s_type;
	entry->t_type = t_type;
	entry->c_type = c_type;
	entry->orig_avd_allowed = orig_avd_allowed;

	hash_add_rcu(SUS_AVD_ALLOWED_HLIST, &entry->node, key);
	SUSFS_LOGI_RL("av_rule '%u %u %u %u' has been added to SUS_AVD_ALLOWED_HLIST\n",
			s_type, t_type, c_type, orig_avd_allowed);
unlock:
	mutex_unlock(&susfs_mutex_lock_sus_avd_allowed_hlist);
	return err;
}

/* callers must be within an RCU read-side critical section */
void susfs_spoof_avd_allowed_rcu(u32 s_type, u32 t_type, u32 c_type, u32 *avd_allowed) {
	struct susfs_sus_av_rule *entry = NULL;
	u32 key = susfs_av_rule_hash(s_type, t_type, c_type);

	hash_for_each_possible_rcu(SUS_AVD_ALLOWED_HLIST, entry, node, key) {
		if (entry->s_type == s_type &&
		    entry->t_type == t_type &&
		    entry->c_type == c_type) {
			*avd_allowed = entry->orig_avd_allowed;
			return;
		}
	}
}
