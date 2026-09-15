#!/usr/bin/env bash
set -euo pipefail

# Native dependencies required by pytsk3/libewf. Run from repository root.
if command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y libewf-dev sleuthkit testdisk afflib-tools
fi
python -m pip install -r requirements.txt
python -c 'import pytsk3, pyewf, regipy; from LnkParse3.lnk_file import LnkFile; print("disk forensics dependencies: ok")'
