"""离线基准共用：只从本地 Git 读取优化前的两个模块，不切分支、不拉取历史。"""

import os
import subprocess
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]
BASE = '7ee658334acc231045ceecf9bbffb24bb2b476ab'


def baseline(module):
    # 仅在调用方已隔离 AGX_HOME 后加载。其余未改动的依赖和工作树共用。
    if module not in ('agx_cli', 'mcp_server') or not os.environ.get('AGX_HOME'):
        raise ValueError('基准模块或隔离环境无效')
    path = f'src/{module}.py'
    try:
        source = subprocess.check_output(
            ['git', '--no-replace-objects', 'cat-file', 'blob', f'{BASE}:{path}'], cwd=ROOT,
            env={**os.environ, 'GIT_NO_LAZY_FETCH': '1'}, stderr=subprocess.DEVNULL,
        )
    except (FileNotFoundError, subprocess.CalledProcessError):
        print(f'本地没有 {BASE[:7]} 的 {path}，只测当前版本。')
        return None
    old = ModuleType(f'baseline_{module}')
    old.__file__ = str(ROOT / path)
    exec(compile(source, f'{BASE[:7]}:{path}', 'exec'), vars(old))
    return old
