#!/bin/sh
set -eu
case "${1-}" in
	""|--native) ;;
	*) exit 2 ;;
esac
[ "$#" -le 1 ]
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
cc=${CC:-cc}
"$cc" -std=c11 -Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=2 \
	auth_record.c test_auth_record.c -lcrypto -o "$tmp/test_auth_record"
"$tmp/test_auth_record"
if [ "${1-}" = --native ]; then
	"$cc" -std=c11 -Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=2 \
		-fPIC -shared -Wl,-z,defs,-z,now,-z,relro \
		auth_record.c pam_pressure_session.c -lpam -lcrypto -o "$tmp/pam_pressure_session.so"
fi
