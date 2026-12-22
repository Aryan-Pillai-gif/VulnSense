import io, os, tarfile, zipfile, pytest
from backend import sourcecode as sc
from tests.helpers import client, mkproj


def zipb(files, symlink=None):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in files.items(): z.writestr(n, d)
        if symlink:
            i = zipfile.ZipInfo(symlink); i.external_attr = (0o120777 << 16); z.writestr(i, "/etc/passwd")
    return b.getvalue()


def test_valid_zip_extracts():
    pid = mkproj("repo", "", name="src"); r = client.post(f"/api/projects/{pid}/source", content=zipb({"proj/app.py": "print(1)", "proj/requirements.txt": "flask==0.12.2"}), headers={"X-Filename": "p.zip"}).json()
    assert r["files"] == 2 and r["source_path"] == f"upload:project-{pid}" and (sc.uploads_dir() / f"project-{pid}" / "proj" / "app.py").read_text() == "print(1)"
    assert client.get(f"/api/projects/{pid}").json()["has_source"] is True


@pytest.mark.parametrize("name", ["../evil.py", "a/../../evil.py", "/abs/evil.py", "C:/evil.py", "..\\evil.py"])
def test_zip_slip_rejected(name):
    pid = mkproj("repo", "", name="slip"); r = client.post(f"/api/projects/{pid}/source", content=zipb({name: "x"}), headers={"X-Filename": "p.zip"}); assert r.status_code == 400
    assert not (sc.uploads_dir() / "evil.py").exists() and not os.path.exists("/abs/evil.py")


def test_symlink_zip_rejected():
    pid = mkproj("repo", "", name="sym"); assert client.post(f"/api/projects/{pid}/source", content=zipb({"a.txt": "x"}, symlink="link"), headers={"X-Filename": "p.zip"}).status_code == 400


def test_zip_bomb_limits(monkeypatch):
    monkeypatch.setenv("MAX_EXTRACT_MB", "1"); pid = mkproj("repo", "", name="bomb")
    assert client.post(f"/api/projects/{pid}/source", content=zipb({"big.txt": "A" * (3 * 1024 * 1024)}), headers={"X-Filename": "b.zip"}).status_code == 400
    monkeypatch.setenv("MAX_EXTRACT_MB", "200"); monkeypatch.setenv("MAX_EXTRACT_FILES", "3")
    assert client.post(f"/api/projects/{pid}/source", content=zipb({f"f{i}": "x" for i in range(10)}), headers={"X-Filename": "b.zip"}).status_code == 400
    monkeypatch.setenv("MAX_UPLOAD_MB", "0"); assert client.post(f"/api/projects/{pid}/source", content=zipb({"a": "x"}), headers={"X-Filename": "b.zip"}).status_code == 413


def test_tar_gz_and_tar_traversal():
    def tgz(name, link=False):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w:gz") as t:
            i = tarfile.TarInfo(name); d = b"x"
            if link: i.type = tarfile.SYMTYPE; i.linkname = "/etc/passwd"; t.addfile(i)
            else: i.size = 1; t.addfile(i, io.BytesIO(d))
        return b.getvalue()
    pid = mkproj("repo", "", name="tar")
    assert client.post(f"/api/projects/{pid}/source", content=tgz("ok/a.py"), headers={"X-Filename": "p.tar.gz"}).status_code == 200
    assert client.post(f"/api/projects/{pid}/source", content=tgz("../x.py"), headers={"X-Filename": "p.tar.gz"}).status_code == 400
    assert client.post(f"/api/projects/{pid}/source", content=tgz("l", link=True), headers={"X-Filename": "p.tar.gz"}).status_code == 400
    assert client.post(f"/api/projects/{pid}/source", content=b"junk", headers={"X-Filename": "p.exe"}).status_code == 400


@pytest.mark.parametrize("url,ok", [("https://github.com/owner/repo", True), ("https://github.com/owner/repo.git", True), ("https://gitlab.com/a/b", True), ("http://github.com/o/r", False), ("https://evil.com/o/r", False),
                                    ("https://user:pw@github.com/o/r", False), ("https://github.com/o/r?x=1", False), ("https://github.com/o", False), ("file:///etc", False), ("https://github.com.evil.com/o/r", False), ("ssh://git@github.com/o/r", False)])
def test_repo_url_validation(url, ok):
    if ok: assert sc.validate_repo_url(url) == url
    else:
        with pytest.raises(sc.SourceError): sc.validate_repo_url(url)


def test_resolve_source_blocks_traversal():
    assert sc.resolve_source({"source_path": None}) is None
    with pytest.raises(sc.SourceError): sc.resolve_source({"source_path": "../../etc"})
    with pytest.raises(sc.SourceError): sc.resolve_source({"source_path": "upload:../../etc"})
