#!/bin/sh
# macOS: 더블클릭 / Linux: 터미널에서 ./start.command
here=$(cd "$(dirname "$0")" && pwd)
for py in python3 python3.14 python3.13 python3.12 python3.11; do
  if "$py" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    PYTHONPATH="$here" exec "$py" -m seccheck "$@"
  fi
done
echo "Python 3.11 이상이 필요합니다: https://www.python.org/downloads/"
exit 2
