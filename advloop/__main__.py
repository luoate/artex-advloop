"""以 ``python -m advloop`` 方式运行启动器命令行。"""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
