"""Customer-supplied source code: safe archive extraction and public git clone. Source is only ever READ by scanners."""
import io, os, re, shutil, subprocess, tarfile, zipfile
from pathlib import Path
from urllib.parse import urlparse
from .config import cfg


class SourceError(Exception):
    pass


def uploads_dir():
    p = Path(cfg.VULNSENSE_DB).resolve().parent / "uploads"; p.mkdir(parents=True, exist_ok=True); return p


def resolve_source(project):
    """Return the Path of the project's source directory, or None. Path traversal is rejected."""
    sp = project.get("source_path")
    if not sp: return None
    if sp.startswith("upload:"):
        p = (uploads_dir() / sp[7:]).resolve(); base = uploads_dir().resolve()
    else:
        p = (cfg.scan_root / sp).resolve(); base = cfg.scan_root
    if base != p and base not in p.parents: raise SourceError("Source path escapes its allowed directory")
    return p if p.is_dir() else None


def _safe_name(name):
    n = name.replace("\\", "/")
    if n.startswith("/") or re.match(r"^[A-Za-z]:", n) or ".." in n.split("/"): raise SourceError(f"Unsafe path in archive: {name[:80]}")
    return n


def save_archive(project_id, data, filename):
    if len(data) > cfg.int("MAX_UPLOAD_MB") * 1024 * 1024: raise SourceError(f"Archive exceeds {cfg.MAX_UPLOAD_MB} MB")
    dest = uploads_dir() / f"project-{project_id}"
    tmp = uploads_dir() / f"project-{project_id}.tmp"
    shutil.rmtree(tmp, ignore_errors=True); tmp.mkdir(parents=True)
    max_bytes, max_files, total, count = cfg.int("MAX_EXTRACT_MB") * 1024 * 1024, cfg.int("MAX_EXTRACT_FILES"), 0, 0
    try:
        if zipfile.is_zipfile(io.BytesIO(data)):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for i in z.infolist():
                    n = _safe_name(i.filename)
                    if (i.external_attr >> 16) & 0o170000 == 0o120000: raise SourceError("Symlinks in archives are not accepted")
                    count += 1; total += i.file_size
                    if count > max_files or total > max_bytes: raise SourceError("Archive is too large when extracted (zip-bomb protection)")
                    target = (tmp / n).resolve()
                    if tmp.resolve() not in target.parents and target != tmp.resolve(): raise SourceError("Path escapes extraction directory")
                    if i.is_dir(): target.mkdir(parents=True, exist_ok=True); continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with z.open(i) as src, open(target, "wb") as out:
                        w = 0
                        while chunk := src.read(65536):
                            w += len(chunk)
                            if w > i.file_size + 1: raise SourceError("Archive entry larger than declared")
                            out.write(chunk)
        elif filename.lower().endswith((".tar.gz", ".tgz", ".tar")):
            with tarfile.open(fileobj=io.BytesIO(data)) as t:
                for m in t.getmembers():
                    n = _safe_name(m.name)
                    if m.issym() or m.islnk() or m.isdev(): raise SourceError("Links and device files in archives are not accepted")
                    count += 1; total += m.size
                    if count > max_files or total > max_bytes: raise SourceError("Archive is too large when extracted")
                    target = (tmp / n).resolve()
                    if tmp.resolve() not in target.parents and target != tmp.resolve(): raise SourceError("Path escapes extraction directory")
                    if m.isdir(): target.mkdir(parents=True, exist_ok=True)
                    elif m.isfile():
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with t.extractfile(m) as src, open(target, "wb") as out: shutil.copyfileobj(src, out)
        else:
            raise SourceError("Unsupported archive. Upload a .zip, .tar.gz or .tgz file")
    except (zipfile.BadZipFile, tarfile.TarError) as e:
        shutil.rmtree(tmp, ignore_errors=True); raise SourceError(f"Could not read archive: {e}")
    except SourceError:
        shutil.rmtree(tmp, ignore_errors=True); raise
    shutil.rmtree(dest, ignore_errors=True); tmp.rename(dest)
    return {"source_path": f"upload:project-{project_id}", "files": count, "bytes": total}


def validate_repo_url(url):
    u = urlparse((url or "").strip())
    if u.scheme != "https" or u.username or u.password or u.query or u.fragment: raise SourceError("Repository URL must be a plain https:// URL without credentials")
    if (u.hostname or "").lower() not in cfg.csv("GIT_HOSTS"): raise SourceError(f"Repository host must be one of: {', '.join(cfg.csv('GIT_HOSTS'))}")
    if not re.fullmatch(r"/[\w.-]+/[\w.-]+?(\.git)?/?", u.path): raise SourceError("URL must look like https://github.com/owner/repo")
    return url.strip()


def clone_repo(project_id, url):
    """Shallow clone of a PUBLIC repository (no credentials are supported). .git is removed afterwards."""
    url = validate_repo_url(url)
    dest = uploads_dir() / f"project-{project_id}"; tmp = uploads_dir() / f"project-{project_id}.tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"}
    try:
        r = subprocess.run(["git", "clone", "--depth", "1", "--single-branch", "--no-tags", "-c", "core.symlinks=false", "-c", "protocol.file.allow=never", "--", url, str(tmp)],
                           capture_output=True, text=True, timeout=180, env=env)
    except FileNotFoundError: raise SourceError("git is not installed in this environment")
    except subprocess.TimeoutExpired: shutil.rmtree(tmp, ignore_errors=True); raise SourceError("git clone timed out")
    if r.returncode != 0: shutil.rmtree(tmp, ignore_errors=True); raise SourceError("git clone failed (is the repository public?): " + r.stderr.strip()[:200])
    shutil.rmtree(tmp / ".git", ignore_errors=True)
    size = sum(f.stat().st_size for f in tmp.rglob("*") if f.is_file() and not f.is_symlink())
    if size > cfg.int("MAX_EXTRACT_MB") * 1024 * 1024: shutil.rmtree(tmp, ignore_errors=True); raise SourceError("Repository is too large")
    shutil.rmtree(dest, ignore_errors=True); tmp.rename(dest)
    return {"source_path": f"upload:project-{project_id}", "repo_url": url, "bytes": size}
