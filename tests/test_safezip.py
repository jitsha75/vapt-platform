import os
import stat
import zipfile

import pytest

from vapt.safezip import Limits, UnsafeArchive, safe_extract


def make(tmp_path, entries, name="a.zip"):
    p = tmp_path / name
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as zf:
        for arcname, data, *mode in entries:
            info = zipfile.ZipInfo(arcname)
            info.compress_type = zipfile.ZIP_DEFLATED
            if mode:
                info.external_attr = mode[0] << 16
            zf.writestr(info, data)
    return p


def test_extracts_normal_archive(tmp_path):
    z = make(tmp_path, [("src/app.py", "print(1)"), ("README.md", "hi")])
    stats = safe_extract(z, tmp_path / "out")
    assert stats["files"] == 2
    assert (tmp_path / "out/src/app.py").read_text() == "print(1)"


@pytest.mark.parametrize("name", ["../evil.py", "a/../../evil.py", "/etc/passwd", "C:/evil.py", "..\\evil.py"])
def test_rejects_traversal(tmp_path, name):
    z = make(tmp_path, [(name, "x")])
    with pytest.raises(UnsafeArchive):
        safe_extract(z, tmp_path / "out")
    assert not (tmp_path / "evil.py").exists()


def test_rejects_symlink(tmp_path):
    z = make(tmp_path, [("link", "/etc/passwd", stat.S_IFLNK | 0o777)])
    with pytest.raises(UnsafeArchive, match="symlink"):
        safe_extract(z, tmp_path / "out")


def test_rejects_zip_bomb_ratio(tmp_path):
    z = make(tmp_path, [("big.txt", "0" * 5_000_000)])
    with pytest.raises(UnsafeArchive, match="ratio"):
        safe_extract(z, tmp_path / "out", Limits(max_ratio=100))


def test_rejects_total_size(tmp_path):
    z = make(tmp_path, [(f"f{i}.bin", os.urandom(100_000)) for i in range(5)])
    with pytest.raises(UnsafeArchive, match="size"):
        safe_extract(z, tmp_path / "out", Limits(max_total_bytes=200_000))


def test_rejects_too_many_files(tmp_path):
    z = make(tmp_path, [(f"f{i}", "x") for i in range(20)])
    with pytest.raises(UnsafeArchive, match="too many"):
        safe_extract(z, tmp_path / "out", Limits(max_files=10))


def test_skips_vendor_dirs(tmp_path):
    z = make(tmp_path, [("node_modules/x/index.js", "x"), (".git/config", "x"), ("app.js", "x")])
    stats = safe_extract(z, tmp_path / "out")
    assert stats["files"] == 1 and stats["skipped"] == 2


def test_rejects_non_zip(tmp_path):
    p = tmp_path / "x.zip"
    p.write_text("not a zip")
    with pytest.raises(UnsafeArchive):
        safe_extract(p, tmp_path / "out")
