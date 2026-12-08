/* sus_path uid filter */
/* The uids of the apps that are denied to see the added sus paths. Other uids
 * within the app uid range are still able to see all added sus paths. */
struct susfs_sus_path_uid_filter_bitmap {
	struct rcu_head                 rcu;
	unsigned long                   bits[SUSFS_UID_FILTER_BITMAP_LEN];
};

static struct susfs_sus_path_uid_filter_bitmap __rcu *sus_path_uid_filter_bitmap;
static DEFINE_MUTEX(susfs_mutex_lock_sus_path_uid_filter);
/* The package names are kept so the uids can be resolved again when an app is
 * installed or uninstalled (reinstalling an app changes its uid). Protected by
 * susfs_mutex_lock_sus_path_uid_filter. */
static char *susfs_sus_path_app_strings = NULL;
/* only one resolving thread at a time */
static atomic_t susfs_sus_path_app_strings_running = ATOMIC_INIT(0);

