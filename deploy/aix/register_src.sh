#!/bin/sh
# Registers BASTIVANE with the AIX System Resource Controller (SRC).
# Run as root. Does not start the subsystem.
#   sh register_src.sh
#   PYTHON=/opt/freeware/bin/python3 sh register_src.sh
set -eu

NAME=bastivane
APP=/opt/bastivane
DATA=/var/bastivane
PYTHON=${PYTHON:-/usr/bin/python3}

fail() { echo "ERROR: $*" >&2; exit 1; }

[ "$(uname -s)" = AIX ] || fail "this script is for AIX only"
[ "$(id -u)" -eq 0 ] || fail "run as root"
[ -f "$APP/bastivane.py" ] || fail "$APP/bastivane.py not found"
[ -x "$PYTHON" ] || fail "$PYTHON not found. Set PYTHON=/path/to/python3"
"$PYTHON" -c 'import sys, fcntl; sys.exit(sys.version_info < (3, 9))' ||
    fail "Python 3.9 or later with the fcntl module is required"
if lssrc -s "$NAME" >/dev/null 2>&1; then
    fail "$NAME is already registered. See 'AIX: removal' in INSTALL.md"
fi

# Dedicated account without login
lsgroup "$NAME" >/dev/null 2>&1 || mkgroup "$NAME"
lsuser "$NAME" >/dev/null 2>&1 ||
    mkuser pgrp="$NAME" home="$DATA" login=false rlogin=false "$NAME"

mkdir -p "$DATA"
touch "$DATA/stderr.log"
chown "$NAME:$NAME" "$DATA" "$DATA/stderr.log"
chmod 750 "$DATA"
chmod 640 "$DATA/stderr.log"

# -S -n 15 -f 9 : stop with SIGTERM, force stop with SIGKILL
# -R -w 20      : restart on abnormal exit; give up after more than 2 in 20 s
# -Q            : single instance
# stdout is discarded because the daemon already writes defense.log
mkssys -s "$NAME" -G "$NAME" -p "$PYTHON" -u "$(id -u "$NAME")" \
    -a "-B $APP/bastivane.py --data-dir $DATA" \
    -i /dev/null -o /dev/null -e "$DATA/stderr.log" \
    -S -n 15 -f 9 -R -w 20 -Q

# Start at boot. Appended to the end of /etc/inittab, after srcmstr.
lsitab "$NAME" >/dev/null 2>&1 ||
    mkitab "$NAME:2:once:/usr/bin/startsrc -s $NAME >/dev/null 2>&1"

echo "Registered. Start with: startsrc -s $NAME"
