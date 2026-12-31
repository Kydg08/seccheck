import sys

if sys.version_info < (3, 11):
    sys.exit("Python 3.11 or newer is required: https://www.python.org/downloads/")

from .cli import main  # noqa: E402

sys.exit(main())
