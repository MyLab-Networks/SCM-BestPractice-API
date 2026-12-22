#!/bin/bash
# BPA Report Tool launcher - double-click to start (opens in Terminal to show progress).
DIR="$(cd "$(dirname "$0")" && pwd)"
export BPA_HOME="$DIR"
/usr/bin/osascript -l JavaScript "$DIR/BPA-Report.js" "$@"
STATUS=$?
if [ $STATUS -ne 0 ]; then
  echo
  echo "The tool reported an error. Review the messages above."
  read -r -p "Press Return to close..." _
fi
exit $STATUS
