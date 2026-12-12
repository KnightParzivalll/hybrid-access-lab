#!/bin/sh
set -eu
mkdir -p /run/sshd

exec /usr/sbin/sshd -D -e -f /dev/null -h /prod/host -o AuthorizedKeysFile=/prod/authorized -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o AllowUsers=diag -o DisableForwarding=yes -o PermitTTY=no
