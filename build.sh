#!/usr/bin/env bash
# shellcheck disable=SC2164

# Constants
WORKDIR="$(pwd)"

# Validate workflow inputs before using them to select repositories and config.
case "$KVER" in
  4.9) ;;
  *)
    echo "[ERROR] Unsupported KVER '${KVER:-<empty>}'; supported kernel version 4.9 only."
    exit 2
    ;;
esac

case "$VARIANT" in
  VNL|BAKASU) ;;
  *)
    echo "[ERROR] Unsupported VARIANT '${VARIANT:-<empty>}'; choose VNL or BAKASU."
    exit 2
    ;;
esac

case "$TODO" in
  kernel|defconfig) ;;
  *)
    echo "[ERROR] Unsupported TODO '${TODO:-<empty>}'; choose kernel or defconfig."
    exit 2
    ;;
esac

#Release tag
RELEASE="v0.2"

#General conf
KERNEL_NAME="RendangKernel"
USER="yourapril01"
HOST="gorenganprjkt"
TIMEZONE="Asia/Jakarta"
ANYKERNEL_REPO="https://github.com/linastorvaldz/AnyKernel3"
ANYKERNEL_BRANCH="master"

#Target conf
KERNEL_REPO="https://github.com/yourapril01/android_kernel_samsung_exynos9810"
KERNEL_BRANCH="fix/a13-boot-deadlock"
KERNEL_DEFCONFIG="exynos9810-crownlte_defconfig"

GKI_RELEASES_REPO="https://github.com/yourapril01/RendangKernel_release"
# susfs4ksu ref for the kernel side. Pinned: the 4.9 branch is what
# py/susfs-4.9-fix.py and py/susfs-4.9-uid-filter.py are written against, and
# BakaSU's driver expects the v2.3.0 sources plus the v2.4.0 UID filter
# backport, so a silent move of the default branch must not change the build.
SUSFS_REPO="https://github.com/wxx9248/susfs4ksu"
SUSFS_REF="kernel-4.9-v2"
#CLANG_URL="https://github.com/linastorvaldz/idk/releases/download/clang-r547379/clang.tgz"
#AOSP_CLANG_VERSION="clang-r596125"
CLANG_URL="$(curl -s https://api.github.com/repos/Neutron-Toolchains/clang-build-catalogue/releases/latest | grep "browser_download_url.*\.tar\.zst" | cut -d '"' -f 4)"
CLANG_BRANCH="" # if it's a github repo
AK3_ZIP_NAME="$KERNEL_NAME-REL-KVER-VARIANT-BUILD_DATE.zip"
OUTDIR="$WORKDIR/out"
KSRC="$WORKDIR/ksrc"
KERNEL_PATCHES="$WORKDIR/kernel-patches"

# Handle error
exec > >(tee "$WORKDIR/build.log") 2>&1
trap 'error "Failed at line $LINENO [$BASH_COMMAND]"' ERR

# Import functions
source "$WORKDIR/functions.sh"

# Set timezone
sudo timedatectl set-timezone "$TIMEZONE" || export TZ="$TIMEZONE"

# Clone kernel source
log "Cloning kernel source from $(simplify_gh_url "$KERNEL_REPO")"
git clone -q --depth=1 --recurse-submodules "$KERNEL_REPO" -b "$KERNEL_BRANCH" "$KSRC"

cd "$KSRC"
LINUX_VERSION=$(make kernelversion)
LINUX_VERSION_CODE=${LINUX_VERSION//./}
DEFCONFIG_FILE=$(find ./arch/arm64/configs -name "$KERNEL_DEFCONFIG")
k_lastcommit=$(git rev-parse --short HEAD)
cd "$WORKDIR"

# Set Kernel zip variant 
log "Setting Kernel variant..."
susfs_included && VARIANT="BakaSU+SuSFS"

# Replace Placeholder in zip name
AK3_ZIP_NAME=${AK3_ZIP_NAME//KVER/$LINUX_VERSION}
AK3_ZIP_NAME=${AK3_ZIP_NAME//VARIANT/$VARIANT}

# Download Clang
CLANG_DIR="$WORKDIR/clang"
CLANG_BIN="${CLANG_DIR}/bin"
if [[ -z "$CLANG_BRANCH" ]]; then
  log "🔽 Downloading Clang..."
  wget -qO clang-archive "$CLANG_URL"
  mkdir -p "$CLANG_DIR"
  case "$(basename $CLANG_URL)" in
    *.tar.* | *.tgz)
      tar -xf clang-archive -C "$CLANG_DIR"
      ;;
    *.7z)
      7z x clang-archive -o"${CLANG_DIR}/" -bd -y > /dev/null
      ;;
    *)
      error "Unsupported file format"
      ;;
  esac
  rm clang-archive

  if [[ $(find "$CLANG_DIR" -mindepth 1 -maxdepth 1 -type d | wc -l) -eq 1 ]] \
    && [[ $(find "$CLANG_DIR" -mindepth 1 -maxdepth 1 -type f | wc -l) -eq 0 ]]; then
    SINGLE_DIR=$(find "$CLANG_DIR" -mindepth 1 -maxdepth 1 -type d)
    mv "$SINGLE_DIR"/* "$CLANG_DIR"/
    rm -rf "$SINGLE_DIR"
  fi
else
  log "🔽 Cloning Clang..."
  git clone --depth=1 -q "$CLANG_URL" -b "$CLANG_BRANCH" "$CLANG_DIR"
fi

# Clone GNU Assembler
log "Cloning GNU Assembler..."
GAS_DIR="$WORKDIR/gas"
git clone --depth=1 -q \
  https://android.googlesource.com/platform/prebuilts/gas/linux-x86 \
  -b main \
  "$GAS_DIR"

export PATH="${CLANG_BIN}:${GAS_DIR}:$PATH"

# Extract clang version
COMPILER_STRING=$(clang --version | head -n 1 | sed 's/(https..*//' | sed 's/ version//')

cd "$KSRC"

## KernelSU setup
if ksu_included; then
  # Remove existing KernelSU drivers
  for KSU_PATH in drivers/staging/kernelsu drivers/kernelsu KernelSU KernelSU-Next; do
    if [[ -d $KSU_PATH ]]; then
      log "KernelSU driver found in $KSU_PATH, Removing..."
      KSU_DIR=$(dirname "$KSU_PATH")

      [[ -f "$KSU_DIR/Kconfig" ]] && sed -i '/kernelsu/d' "$KSU_DIR/Kconfig"
      [[ -f "$KSU_DIR/Makefile" ]] && sed -i '/kernelsu/d' "$KSU_DIR/Makefile"

      rm -rf $KSU_PATH
    fi
  done
  
  # BakaSU Things
  # Without Susfs
  #config --enable CONFIG_KSU
  #config --enable CONFIG_KSU_MANUAL_HOOK
  #patch -p1 --forward < $KERNEL_PATCHES/hooks/manual-hook-baka.patch
  # Susfs Include
  config --enable CONFIG_KALLSYMS_ALL
  config --enable CONFIG_KSU
  patch -p1 --forward < $KERNEL_PATCHES/patches/uapi-export-fscrypt.patch

  install_ksu 'Baka-SU/BakaSU' 'main'

  # selinux-hide phase 1 (driver side): snapshot the stock policy (serialized
  # from BakaSU's pre-injection backup_policydb) before apply_kernelsu_rules()
  # injects the ksu domain/rules. The kernel-side reader hook (02) serves this
  # snapshot to /sys/fs/selinux/policy readers. CONFIG_KSU_SUSFS-gated both
  # sides (KSU_SUSFS is BakaSU's hooking-method choice on 4.9).
  log "Applying selinux-hide driver snapshot patch (BakaSU)"
  patch -p1 --forward -d "$KSRC/KernelSU" \
    < "$KERNEL_PATCHES/selinux-hide/01-driver-snapshot-bakasu.patch" \
    || error "selinux-hide 01-driver-snapshot-bakasu.patch failed"
fi

# SUSFS
if susfs_included; then
  # Kernel-side
  log "Applying kernel-side susfs patches"
  SUSFS_DIR="$WORKDIR/susfs"
  SUSFS_PATCHES="${SUSFS_DIR}/kernel_patches"

  git clone --depth=1 -q -b "$SUSFS_REF" "$SUSFS_REPO" "$SUSFS_DIR"
  cp -R "$SUSFS_PATCHES"/fs/* ./fs
  cp -R "$SUSFS_PATCHES"/include/* ./include
  patch -p1 --no-backup-if-mismatch < "$SUSFS_PATCHES/50_add_susfs_in_kernel-4.9.patch" || true
  python3 "$WORKDIR/py/susfs-4.9-fix.py" "$KSRC" || {
  log "=== fs/stat.c (first 220 lines) ==="
  sed -n '1,220p' fs/stat.c
  error "susfs-4.9-fix.py failed"
  }

  # BakaSU's driver is written against susfs v2.4.0 and dispatches the UID
  # filter commands, which the v2.3.0 4.9 patches above do not have.
  log "Backporting susfs v2.4.0 UID filter commands"
  python3 "$WORKDIR/py/susfs-4.9-uid-filter.py" "$KSRC" || {
  error "susfs-4.9-uid-filter.py failed"
  }

  # selinux-hide phase 1 (kernel side): security_read_policy serves the
  # driver's stock-policy snapshot; sel_policy_open sizes the inode to match.
  # Identical patch to the KSUN base (same kernel tree, same accessor name);
  # applies against pristine files (BakaSU Kbuild seds run later, at make).
  log "Applying selinux-hide read-policy hook"
  patch -p1 --forward < "$KERNEL_PATCHES/selinux-hide/02-read-policy-hook.patch" \
    || error "selinux-hide 02-read-policy-hook.patch failed"

  # anything still rejected is unexpected, so stop and show it
  if find . -name '*.rej' | grep -q .; then
  log "=== REJECTS ==="
  find . -name '*.rej' -print -exec cat {} \;
  error "SuSFS patch has unexpected rejects"
  fi
  
  SUSFS_VERSION=$(grep -E '^#define SUSFS_VERSION' ./include/linux/susfs.h | cut -d' ' -f3 | sed 's/"//g')
  config --enable CONFIG_KSU_SUSFS
  # BakaSU's driver gates its UID filter hook on this one; it depends on
  # CONFIG_KSU_SUSFS, so it has to be enabled after it
  config --enable CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
else
  config --disable CONFIG_KSU_SUSFS
fi

# set localversion
if [[ $TODO == "kernel" ]]; then
  if [[ $STATUS == "BETA" ]]; then
    SUFFIX="$k_lastcommit"
  else
    SUFFIX="$RELEASE"
  fi
  config --set-str CONFIG_LOCALVERSION "-$KERNEL_NAME/$SUFFIX"
  config --disable CONFIG_LOCALVERSION_AUTO
  sed -i 's/echo "+"/# echo "+"/g' scripts/setlocalversion
fi

# Declare needed variables
export KBUILD_BUILD_USER="$USER"
export KBUILD_BUILD_HOST="$HOST"
KBUILD_BUILD_TIMESTAMP=$(date -R)
export KBUILD_BUILD_TIMESTAMP
export KCFLAGS="-w"
MAKE_ARGS=(
  LLVM=1
  LLVM_IAS=1
  ARCH=arm64
  CROSS_COMPILE=aarch64-linux-gnu-
  CROSS_COMPILE_COMPAT=arm-linux-gnueabi-
  CROSS_COMPILE_ARM32=arm-linux-gnueabi-
  "-j$(nproc --all)"
  "O=$OUTDIR"
)

KERNEL_IMAGE="$OUTDIR/arch/arm64/boot/Image"
MODULE_SYMVERS="$OUTDIR/Module.symvers"

text=$(
  cat << EOF
Kernel version: \`${LINUX_VERSION}\`
Build Date: \`${KBUILD_BUILD_TIMESTAMP}\`
Variant: \`${VARIANT}\`
SuSFS: \`$(susfs_included && echo "${SUSFS_VERSION}" || echo "None")\`
Compiler: \`${COMPILER_STRING}\`
Last Commit: [$(simplify_gh_url "$KERNEL_REPO")@${k_lastcommit}](${KERNEL_REPO}/commit/${k_lastcommit})
EOF
)

# Merge config
if [[ "$CONFIG_TO_MERGE" ]]; then
  log "Merging configs..."
  for config in $CONFIG_TO_MERGE; do
    if [ -f "$WORKDIR/configs/$config" ]; then
      cat $WORKDIR/configs/$config >> $DEFCONFIG_FILE
    fi
  done
fi

log "Generating .config..."
make "${MAKE_ARGS[@]}" "$KERNEL_DEFCONFIG"

# Upload defconfig if we are doing defconfig
if [[ $TODO == "defconfig" ]]; then
  log "Uploading defconfig..."
  upload_file "$OUTDIR/.config"
  exit 0
fi

# Build the actual kernel
log "Building kernel..."
make "${MAKE_ARGS[@]}"

# Clone AnyKernel
log "Cloning anykernel from $(simplify_gh_url "$ANYKERNEL_REPO")"
git clone -q --depth=1 $ANYKERNEL_REPO -b $ANYKERNEL_BRANCH anykernel

cd anykernel

# Set kernel string in anykernel
if [[ $STATUS == "BETA" ]]; then
  BUILD_DATE=$(date -d "$KBUILD_BUILD_TIMESTAMP" +"%Y%m%d-%H%M")
  AK3_ZIP_NAME=${AK3_ZIP_NAME//BUILD_DATE/$BUILD_DATE}
  AK3_ZIP_NAME=${AK3_ZIP_NAME//-REL/}
  sed -i \
    "s/kernel.string=.*/kernel.string=${KERNEL_NAME} ${LINUX_VERSION} (${BUILD_DATE}) ${VARIANT}/g" \
    anykernel.sh
else
  AK3_ZIP_NAME=${AK3_ZIP_NAME//-BUILD_DATE/}
  AK3_ZIP_NAME=${AK3_ZIP_NAME//REL/$RELEASE}
  sed -i \
    "s/kernel.string=.*/kernel.string=${KERNEL_NAME} ${RELEASE} ${LINUX_VERSION} ${VARIANT}/g" \
    anykernel.sh
fi

# Set supported kernel version in anykernel
sed -i "s/supported_kver=.*/supported_kver='$KVER'/g" anykernel.sh

# Zip the anykernel
log "Zipping anykernel..."
cp "$KERNEL_IMAGE" .
zip -r9 "$WORKDIR/$AK3_ZIP_NAME" ./*
cd "$OLDPWD"

if [[ $STATUS != "BETA" ]]; then
  echo "BASE_NAME=$KERNEL_NAME-$VARIANT" >> "$GITHUB_ENV"
  mkdir -p "$WORKDIR/artifacts"
  mv "$WORKDIR"/*.zip "$WORKDIR/artifacts"
fi

if [[ $LAST_BUILD == "true" ]] && [[ $STATUS != "BETA" ]]; then
  (
    echo "LINUX_VERSION=$LINUX_VERSION"
    echo "SUSFS_VERSION=$(curl -s https://github.com/wxx9248/susfs4ksu/blob/kernel-4.9-v2/kernel_patches/include/linux/susfs.h | grep -E '^#define SUSFS_VERSION' | cut -d' ' -f3 | sed 's/"//g')"
    echo "KERNEL_NAME=$KERNEL_NAME"
    echo "RELEASE_REPO=$(simplify_gh_url "$GKI_RELEASES_REPO")"
    echo "RELEASE=$RELEASE"
    echo "KVER=$KVER"
  ) >> "$WORKDIR/artifacts/info.txt"
fi

if [[ $STATUS == "BETA" ]]; then
  upload_file "$WORKDIR/$AK3_ZIP_NAME" "$text"
  upload_file "$WORKDIR/build.log"
else
  send_msg "✅ Build Succeeded for $VARIANT variant."
fi

exit 0
