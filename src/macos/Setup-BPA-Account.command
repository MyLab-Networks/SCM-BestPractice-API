#!/bin/bash
# BPA Report Tool - one-time service account setup. Double-click to start.
DIR="$(cd "$(dirname "$0")" && pwd)"
/usr/bin/osascript -l JavaScript "$DIR/Setup-BPA-Account.js" "$@"
STATUS=$?
if [ $STATUS -ne 0 ]; then
  echo
  echo "Setup reported an error. Review the messages above."
  read -r -p "Press Return to close..." _
fi
exit $STATUS
