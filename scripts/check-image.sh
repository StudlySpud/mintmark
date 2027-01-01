#!/usr/bin/env bash
# Checks the minter's image is hardened as the Dockerfile says (product spec N8, section 7.4):
# ssh-keygen signs with a read-only root as non-root uid 65532, the root filesystem cannot be
# written under --read-only, and no setuid or setgid file is left. Used by CI's image job on the
# source-built and release-target images, and by the release workflow on the published image.
#
#   scripts/check-image.sh IMAGE [PLATFORM]
#
# PLATFORM (e.g. linux/arm64) is passed to every docker run, so an image for another platform is
# run under QEMU on purpose rather than refused by a container store that checks the platform.
# Needs docker and ssh-keygen on the machine running it. Exits non-zero, naming the failure.
set -euo pipefail

[ $# -eq 1 ] || [ $# -eq 2 ] || { echo "usage: scripts/check-image.sh IMAGE [PLATFORM]" >&2; exit 2; }
image=$1
plat=()
[ $# -eq 2 ] && plat=(--platform "$2")
cd "$(dirname "$0")/.."

w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
chmod 0777 "$w"

# ssh-keygen signs, read-only, as non-root, with each key type; the signature verifies.
run() { docker run "${plat[@]}" --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
	-v "$w:/w" --entrypoint /usr/bin/ssh-keygen "$image" "$@"; }
printf 'mintmark image probe\n' >"$w/msg"
for type in ed25519 mldsa44-ed25519; do # every type a minter may generate (signing_key_type)
	rm -f "$w/msg.sig"
	run -q -t "$type" -N "" -C probe -f "/w/$type" ||
		{ echo "the image's ssh-keygen makes no $type key"; exit 1; }
	run -Y sign -f "/w/$type" -n mintmark/v1 /w/msg
	printf 'probe namespaces="mintmark/v1" %s\n' "$(cat "$w/$type.pub")" >"$w/allowed"
	if [ "$type" = ed25519 ]; then
		ssh-keygen -Y verify -f "$w/allowed" -I probe -n mintmark/v1 -s "$w/msg.sig" <"$w/msg"
	else # this machine's ssh-keygen may be older than OpenSSH 10.6: the image's own checks it
		docker run "${plat[@]}" -i --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true -v "$w:/w" \
			--entrypoint /usr/bin/ssh-keygen "$image" \
			-Y verify -f /w/allowed -I probe -n mintmark/v1 -s /w/msg.sig <"$w/msg"
	fi
done

[ "$(docker image inspect -f '{{.Config.User}}' "$image")" = "65532:65532" ] ||
	{ echo "the image does not run as 65532"; exit 1; }
[ "$(docker run "${plat[@]}" --rm --entrypoint /usr/bin/id "$image" -u)" = "65532" ] ||
	{ echo "the image's process is not uid 65532"; exit 1; }

# As root, so only --read-only can stop the write; the control without it must succeed, or the
# check proves nothing.
docker run "${plat[@]}" --rm --user 0 --entrypoint /usr/bin/touch "$image" /probe ||
	{ echo "control: root could not write / even without --read-only"; exit 1; }
if docker run "${plat[@]}" --rm --read-only --user 0 --entrypoint /usr/bin/touch "$image" /probe 2>/dev/null; then
	echo "the root filesystem is writable under --read-only"
	exit 1
fi

# No setuid or setgid files. Control: the same find does see the base image's.
suid() { docker run "${plat[@]}" --rm --user 0 --entrypoint /usr/bin/find "$1" / -xdev -perm /6000 -type f; }
base=$(sed -n 's/^FROM \(debian:[^ ]*\).*/\1/p' Dockerfile)
[ -n "$base" ] || { echo "no Debian base in the Dockerfile"; exit 1; }
[ -n "$(suid "$base")" ] || { echo "control: find saw no setuid files in $base"; exit 1; }
left=$(suid "$image")
[ -z "$left" ] || { echo "setuid or setgid files remain:"; echo "$left"; exit 1; }

# The binary runs, and the image has no Git: it is the minter only, not a CI tool.
docker run "${plat[@]}" --rm "$image" version >/dev/null || { echo "the image's mintmark does not run"; exit 1; }
if docker run "${plat[@]}" --rm --entrypoint /bin/sh "$image" -c 'command -v git' >/dev/null 2>&1; then
	echo "the image contains git: it is the minter only"
	exit 1
fi
echo "image $image: hardened as expected"
