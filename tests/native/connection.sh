#!/bin/sh
# Read-only already-built/signed proof binary; this script does not sign or change networking.
set -eu
[ "$(uname -s)" = Darwin ] || { echo 'macOS required' >&2; exit 2; }
[ "$#" = 2 ] || { echo 'Usage: connection.sh /absolute/path/to/connection interfaceName' >&2; exit 2; }
case "$1" in /*) ;; *) echo 'Use an explicit absolute proof binary path' >&2; exit 2 ;; esac
[ -x "$1" ] || { echo 'Proof binary is not executable' >&2; exit 2; }
exec "$1" "$2"
