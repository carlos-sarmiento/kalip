#!/bin/sh
set -eu

if [ -z "${PATH:-}" ]; then
	export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi

nss_wrapper=/usr/lib/libnss_wrapper.so
if [ -r "$nss_wrapper" ]; then
	: "${KALIP_NSS_WRAPPER_DIR:=/var/lib/kalip/nss_wrapper}"
	uid=$(id -u)
	gid=$(id -g)
	mkdir -p "$KALIP_NSS_WRAPPER_DIR"
	chmod 700 "$KALIP_NSS_WRAPPER_DIR"
	printf 'kalip-runtime:x:%s:%s:Kalip runtime user:/var/lib/kalip:/sbin/nologin\n' "$uid" "$gid" > "$KALIP_NSS_WRAPPER_DIR/passwd"
	printf 'kalip-runtime:x:%s:\n' "$gid" > "$KALIP_NSS_WRAPPER_DIR/group"
	export NSS_WRAPPER_PASSWD="$KALIP_NSS_WRAPPER_DIR/passwd"
	export NSS_WRAPPER_GROUP="$KALIP_NSS_WRAPPER_DIR/group"
	case ":${LD_PRELOAD:-}:" in
		*":$nss_wrapper:"*) ;;
		*) export LD_PRELOAD="$nss_wrapper${LD_PRELOAD:+:$LD_PRELOAD}" ;;
	esac
fi

: "${KALIP_SSH_PRIVATE_KEY_FILE:=/var/lib/kalip/ssh/private_key}"
: "${KALIP_SSH_KNOWN_HOSTS_FILE:=/var/lib/kalip/ssh/known_hosts}"

if [ -n "${GIT_SSH_PRIVATE_KEY:-}" ]; then
	ssh_dir=$(dirname "$KALIP_SSH_PRIVATE_KEY_FILE")
	mkdir -p "$ssh_dir"
	chmod 700 "$ssh_dir"
	umask 077
	printf '%s\n' "$GIT_SSH_PRIVATE_KEY" > "$KALIP_SSH_PRIVATE_KEY_FILE"
	chmod 600 "$KALIP_SSH_PRIVATE_KEY_FILE"
	unset GIT_SSH_PRIVATE_KEY
	export KALIP_SSH_PRIVATE_KEY_FILE
	export KALIP_SSH_KNOWN_HOSTS_FILE

	if [ -z "${GIT_SSH_COMMAND:-}" ]; then
		export GIT_SSH_COMMAND="ssh -i '$KALIP_SSH_PRIVATE_KEY_FILE' -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile='$KALIP_SSH_KNOWN_HOSTS_FILE'"
	fi
fi

if [ "$#" -eq 0 ]; then
	set -- /usr/local/bin/kalip
elif [ "${1#-}" != "$1" ]; then
	set -- /usr/local/bin/kalip "$@"
fi

exec "$@"
