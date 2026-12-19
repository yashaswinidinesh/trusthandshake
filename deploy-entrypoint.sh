#!/bin/sh
set -eu
umask 077
: "${ADMIN_PASSWORD:?Configure ADMIN_PASSWORD in Railway Variables}"
: "${TRUST_BASE_URL:?Configure TRUST_BASE_URL in Railway Variables}"
case "$TRUST_BASE_URL" in https://*) ;; *) echo 'TRUST_BASE_URL must use HTTPS' >&2; exit 1;; esac
DATA_DIR=${DATA_DIR:-/data}
export DATA_DIR
[ "$DATA_DIR" = /data ] || { echo 'Expected dedicated /data volume' >&2; exit 1; }
mkdir -p "$DATA_DIR"
if [ ! -e "$DATA_DIR/config.yaml" ]; then
  cat > "$DATA_DIR/config.yaml" <<'YAML'
name: TrustHandshake Demo
title: Fictional development profile
email: demo@example.test
introduction: Fictional profile for testing. Do not enter private contact information.
YAML
fi
chown -R trust:trust "$DATA_DIR"
chmod 700 "$DATA_DIR"
chmod 600 "$DATA_DIR/config.yaml"
exec su-exec trust:trust /usr/local/bin/trusthandshake
