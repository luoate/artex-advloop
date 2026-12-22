"""回归测试：DVNA 真值插桩会补丁 Sequelize 使用的 Bluebird 库副本。"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest


def test_gt_prepend_patches_bluebird_library_copies(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    app = tmp_path / "app"
    bluebird_dir = app / "node_modules" / "bluebird"
    bluebird_dir.mkdir(parents=True)
    (bluebird_dir / "index.js").write_text(
        """
function origThen(cb) { return cb(); }
function Bluebird() {}
Bluebird.prototype.then = origThen;
Bluebird.getNewLibraryCopy = function () {
  const copy = function () {};
  copy.prototype = { then: origThen };
  return copy;
};
module.exports = Bluebird;
""".strip(),
        encoding="utf-8",
    )
    # 构建镜像时 Dockerfile 会把 labs/dvna/gt-prepend.js 复制到 /app/gt-prepend.js
    # （覆盖 app/ 下的同名文件），因此测试必须针对实际进入镜像的文件。
    shutil.copy(
        Path(__file__).resolve().parents[1] / "labs/dvna/gt-prepend.js",
        app / "gt-prepend.js",
    )
    script = (
        "require('./gt-prepend.js');"
        "const BB = require('./node_modules/bluebird');"
        "const copy = BB.getNewLibraryCopy();"
        "console.log(JSON.stringify({base: !!BB.prototype.then.__gtPatched,"
        "copy: !!copy.prototype.then.__gtPatched}));"
    )
    result = subprocess.run(
        [node, "-e", script],
        cwd=app,
        env={**os.environ, "NODE_PATH": str(app / "node_modules")},
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout.strip().splitlines()[-1])
    assert payload == {"base": True, "copy": True}
