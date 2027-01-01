"""Self-update like 3x-ui / PasarGuard: check GitHub, one-click update, restart.

- Current version + commit are shown in the panel.
- Check: GitHub API latest commit on main of humaninindia99-bot/TIREXNET-DNS
  (falls back to latest release tag).
- Apply: backup DB, git pull --ff-only (or download main tarball when the
  install is not a git checkout), then restart the systemd service; when not
  under systemd, re-exec the process.
- Auto-update: panel toggle; a background thread checks every 6 hours and
  applies automatically when enabled.
"""
import json, os, shutil, subprocess, sys, tarfile, threading, time, urllib.request

VERSION = "1.3.1"
REPO = "humaninindia99-bot/TIREXNET-DNS"
BRANCH = "main"
APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHA_FILE = os.path.join(APP_DIR, ".tirexnet-version")


def local_sha():
    try:
        return open(SHA_FILE).read().strip()
    except Exception:
        try:
            return subprocess.check_output(
                ["git", "-C", APP_DIR, "rev-parse", "HEAD"], text=True, timeout=5).strip()
        except Exception:
            return ""


def _get_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "TIREXNET-DNS",
                                                "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode())


def check_update():
    """Return dict: current, latest, update_available, message."""
    cur = local_sha()
    try:
        data = _get_json(f"https://api.github.com/repos/{REPO}/commits/{BRANCH}")
        latest = data.get("sha", "")
        msg = (data.get("commit", {}).get("message", "") or "").splitlines()[0:1]
        return {"version": VERSION, "current": cur[:7] or "unknown",
                "latest": latest[:7], "latest_full": latest,
                "update_available": bool(latest and cur and latest != cur),
                "known": bool(cur), "message": msg[0] if msg else ""}
    except Exception as e:
        return {"version": VERSION, "current": cur[:7] or "unknown", "latest": "",
                "update_available": False, "known": bool(cur),
                "message": f"check failed: {e}"}


def apply_update(db_path=None):
    """Backup, pull new code, restart. Returns (ok, log)."""
    log = []
    try:
        if db_path and os.path.exists(db_path):
            bak = db_path + ".bak-" + time.strftime("%Y%m%d%H%M%S")
            shutil.copy2(db_path, bak); log.append(f"db backup: {bak}")
        if os.path.isdir(os.path.join(APP_DIR, ".git")):
            out = subprocess.run(["git", "-C", APP_DIR, "pull", "--ff-only"],
                                 capture_output=True, text=True, timeout=180)
            log.append((out.stdout + out.stderr).strip()[-500:])
            if out.returncode != 0:
                return False, "\n".join(log)
            sha = subprocess.check_output(
                ["git", "-C", APP_DIR, "rev-parse", "HEAD"], text=True).strip()
        else:
            url = f"https://codeload.github.com/{REPO}/tar.gz/refs/heads/{BRANCH}"
            tmp = "/tmp/tirexnet-dns-update.tar.gz"
            urllib.request.urlretrieve(url, tmp)
            with tarfile.open(tmp) as tf:
                tf.extractall("/tmp/tirexnet-dns-update", filter="data")
            src = f"/tmp/tirexnet-dns-update/TIREXNET-DNS-{BRANCH}"
            for name in os.listdir(src):
                if name in (".git", "screenshots"):
                    continue
                s, d = os.path.join(src, name), os.path.join(APP_DIR, name)
                if os.path.isdir(s):
                    shutil.copytree(s, d, dirs_exist_ok=True)
                else:
                    shutil.copy2(s, d)
            sha = check_update().get("latest_full", "")
            log.append("updated from tarball")
        if sha:
            open(SHA_FILE, "w").write(sha)
        log.append("restarting…")
        threading.Thread(target=_restart, daemon=True).start()
        return True, "\n".join(log)
    except Exception as e:
        return False, "\n".join(log + [f"error: {e}"])


def _restart():
    time.sleep(1.5)
    r = subprocess.run(["systemctl", "restart", "tirexnet-dns"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        os.execv(sys.executable, [sys.executable] + sys.argv)


def auto_update_loop(db, db_path=None):
    while True:
        time.sleep(6 * 3600)
        try:
            if db.get("auto_update", "0") == "1":
                info = check_update()
                if info["update_available"]:
                    apply_update(db_path)
                    return
        except Exception:
            pass
