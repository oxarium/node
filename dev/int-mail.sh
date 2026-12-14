#!/usr/bin/env bash
# The newest message the int stack's control plane wrote (MAIL_DIR=/mail, INT_SIGNIN=1), raw
# as it would have been sent; with ADDRESS, the newest one to ADDRESS. Empty output when
# there is none. No SMTP anywhere: the backend writes one .eml file per message into the
# stack's `mail` volume, readable only by its uid (65532), so a throwaway container with that
# uid reads it.
#
#   dev/int-mail.sh [ADDRESS]
#   dev/int-mail.sh --list        one line per message: file, To, Subject
set -euo pipefail
PROJECT="${INT_PROJECT:-oxarium-int}"
read_mail() {
  docker run --rm -i --network none --user 65532:65532 -v "${PROJECT}_mail:/mail:ro" \
    -e ADDRESS="${1:-}" -e LIST="${2:-}" --entrypoint sh node:22-alpine -c '
      cd /mail 2>/dev/null || exit 0
      files=$(ls -1 *.eml 2>/dev/null | sort -r) || exit 0
      for f in $files; do
        to=$(sed -n "/^\r\{0,1\}$/q; s/^To: //Ip" "$f" | tr -d "\r")
        if [ -n "$LIST" ]; then
          echo "$f	$to	$(sed -n "/^\r\{0,1\}$/q; s/^Subject: //Ip" "$f" | tr -d "\r")"
        elif [ -z "$ADDRESS" ] || printf "%s" "$to" | grep -qiF -- "$ADDRESS"; then
          cat "$f"; exit 0
        fi
      done'
}
if [ "${1:-}" = --list ]; then read_mail "" 1; else read_mail "${1:-}"; fi
