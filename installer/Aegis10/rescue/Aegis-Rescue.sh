#!/bin/bash
set -eu

kit=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
usage() {
    echo "Usage: bash Aegis-Rescue.sh --list | --partition /dev/DEVICE | --folder /path"
}
if [[ ${1:-} == --list && $# == 1 ]]; then
    exec lsblk -o NAME,PATH,SIZE,FSTYPE,LABEL,MOUNTPOINTS
fi
if [[ $# != 2 || ( $1 != --partition && $1 != --folder ) ]]; then
    usage >&2
    exit 2
fi
if [[ $(uname -m) != x86_64 ]]; then
    echo 'Aegis Rescue requires x86-64 Linux.' >&2
    exit 2
fi
shopt -s nullglob
databases=("$kit"/signatures/*.cvd "$kit"/signatures/*.cld)
if (( ${#databases[@]} == 0 )); then
    echo 'No definitions found. Use Export rescue scanner in Aegis after updating signatures.' >&2
    exit 2
fi

work=$(mktemp -d)
mounted=0
cleanup() {
    if (( mounted )); then
        if ! sudo umount -- "$work/scan"; then
            echo "Could not unmount $work/scan. Close files on the mounted volume and unmount it manually." >&2
            return
        fi
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cp -- "$kit/clamscan" "$work/clamscan"
chmod u+x "$work/clamscan"
export LD_LIBRARY_PATH="$kit/lib"

if [[ $1 == --partition ]]; then
    device=$(realpath -e -- "$2")
    if [[ ! -b $device ]] || ! command -v ntfs-3g >/dev/null; then
        echo 'Choose an NTFS block device and use a live system with ntfs-3g available.' >&2
        exit 2
    fi
    if [[ $(sudo blkid -o value -s TYPE -- "$device" || true) != ntfs ]]; then
        echo 'This is not an accessible NTFS partition. The scanner does not unlock BitLocker.' >&2
        exit 2
    fi
    if findmnt -rn -S "$device" >/dev/null; then
        echo 'The selected partition is already mounted. Unmount it in the live environment first.' >&2
        exit 2
    fi
    mkdir "$work/scan"
    mount_options="ro,norecover,nodev,nosuid,noexec,uid=$(id -u),gid=$(id -g),fmask=0177,dmask=0077"
    sudo mount -t ntfs-3g -o "$mount_options" -- "$device" "$work/scan"
    mounted=1
    if [[ ,$(findmnt -rn -o OPTIONS -M "$work/scan"), != *,ro,* ]]; then
        echo 'Could not verify a read-only mount.' >&2
        exit 2
    fi
    target="$work/scan"
else
    target=$(realpath -e -- "$2")
    if [[ ! -d $target ]]; then
        echo 'Choose a directory to scan.' >&2
        exit 2
    fi
fi

printf 'Aegis Rescue | report-only scan of %s\n' "$target"
code=0
"$work/clamscan" --database="$kit/signatures" --cvdcertsdir="$kit/certs" \
    --recursive --infected --cross-fs=no --follow-dir-symlinks=0 --follow-file-symlinks=0 \
    --max-filesize=0 --max-scansize=2147483648 --alert-exceeds-max=yes --alert-encrypted=yes \
    --scan-mail=yes -- "$target" || code=$?
exit "$code"
