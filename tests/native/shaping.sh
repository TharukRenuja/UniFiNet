#!/bin/sh
# macOS read-only SDK/tool preflight. No sudo, rule reads, pipe creation or service changes.
set -eu
[ "$(uname -s)" = Darwin ] || { echo 'macOS required; no checks run' >&2; exit 2; }
printf 'macosVersion='
/usr/bin/sw_vers -productVersion
printf 'architecture='
/usr/bin/uname -m
for tool in /sbin/dnctl /sbin/pfctl /usr/bin/xcrun; do
    if [ -x "$tool" ]; then printf 'toolAvailable=%s\n' "$tool"; else printf 'toolMissing=%s\n' "$tool"; fi
done
if [ ! -x /usr/bin/xcrun ]; then echo 'sdkCheck=unavailable'; exit 3; fi
sdkPath=$(/usr/bin/xcrun --sdk macosx --show-sdk-path)
printf 'sdkVersion='
/usr/bin/xcrun --sdk macosx --show-sdk-version
# Compile only: source is supplied on stdin, with no private macros or guessed ABI.
if /usr/bin/xcrun --sdk macosx clang -isysroot "$sdkPath" -x c -std=c11 -Wall -Werror -fsyntax-only - <<'C'
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip_dummynet.h>
_Static_assert(sizeof(struct dn_pipe)>0,"public dummynet pipe declaration");
int main(void) { return IP_DUMMYNET_CONFIGURE == 0; }
C
then
    echo 'publicDummynetDeclarations=available'
else
    echo 'publicDummynetDeclarations=unavailable; native adapter ABI requires further investigation'
    exit 4
fi
echo 'result=preflightOnly; shaping and traffic selection not verified'
