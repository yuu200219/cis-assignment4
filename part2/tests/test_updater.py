"""End-to-end test of the two-signer check with real git + gpg (no AWS needed)."""
import os, subprocess, sys, tempfile, shutil, zipfile, io
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]


def load_updater():
    import importlib.util
    spec = importlib.util.spec_from_file_location("updater_app", ROOT / "lambda/code_updater/app.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod


def sh(*cmd, cwd=None, env=None):
    env = {**(env or os.environ), "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout


@pytest.fixture(scope="module")
def world():
    base = Path(tempfile.mkdtemp())
    keys_dir = base / "trusted_keys"; keys_dir.mkdir()
    people = {}
    for name in ("alice", "bob", "mallory"):
        home = base / f"gpg-{name}"; home.mkdir(mode=0o700)
        env = {**os.environ, "GNUPGHOME": str(home)}
        sh("gpg", "--batch", "--passphrase", "", "--quick-gen-key", f"{name} <{name}@example.com>", "ed25519", "sign", "never", env=env)
        fpr = sh("gpg", "--with-colons", "--list-keys", env=env).split("fpr:::::::::")[1].split(":")[0]
        pub = sh("gpg", "--armor", "--export", fpr, env=env)
        if name != "mallory":                       # mallory is NOT trusted
            (keys_dir / f"{name}.asc").write_text(pub)
        people[name] = (env, fpr)

    origin = base / "origin.git"; sh("git", "init", "--quiet", "--bare", "-b", "main", str(origin))
    work = base / "work"; sh("git", "clone", "--quiet", str(origin), str(work))

    def git(person, *args):
        env, fpr = people[person]
        return sh("git", "-c", f"user.name={person}", "-c", f"user.email={person}@example.com",
                  "-c", f"user.signingkey={fpr}", "-c", "gpg.format=openpgp", "-c", "tag.gpgSign=false", *args, cwd=work, env=env)

    src = work / "lambda" / "access_broker"; src.mkdir(parents=True)
    (src / "app.py").write_text("def handler(e, c):\n    return 'v1'\n")
    git("alice", "add", "."); git("alice", "commit", "-q", "-S", "-m", "v1")
    c1 = git("alice", "rev-parse", "HEAD").strip()
    git("bob", "tag", "-s", f"approve/bob/{c1[:8]}", c1, "-m", "LGTM")

    (src / "app.py").write_text("def handler(e, c):\n    return 'v2'\n")
    git("alice", "commit", "-q", "-a", "-S", "-m", "v2")          # only alice signed
    c2 = git("alice", "rev-parse", "HEAD").strip()
    git("mallory", "tag", "-s", f"approve/mallory/{c2[:8]}", c2, "-m", "trust me")

    (src / "app.py").write_text("def handler(e, c):\n    return 'v3'\n")
    git("alice", "commit", "-q", "-a", "-m", "v3 unsigned")
    c3 = git("alice", "rev-parse", "HEAD").strip()
    git("alice", "tag", "-s", f"approve/alice/{c3[:8]}", c3, "-m", "me")
    git("bob", "tag", "-s", f"approve/bob/{c3[:8]}", c3, "-m", "me too")
    git("alice", "push", "-q", "origin", "main", "--tags")

    os.environ["KEYS_DIR"] = str(keys_dir)
    os.environ["HOME"] = str(base)
    yield load_updater(), f"file://{origin}", (c1, c2, c3)
    shutil.rmtree(base, ignore_errors=True)


def test_commit_plus_tag_from_two_people_passes(world):
    app, url, (c1, c2, c3) = world
    commit, signers, z = app.verify_and_package(url, c1, None)
    assert commit == c1 and set(signers) == {"alice", "bob"}
    files = zipfile.ZipFile(io.BytesIO(z)).namelist()
    assert files == ["app.py"]          # zipped relative to SOURCE_DIR
    assert b"v1" in zipfile.ZipFile(io.BytesIO(z)).read("app.py")


def test_untrusted_second_signer_rejected(world):
    app, url, (c1, c2, c3) = world
    with pytest.raises(app.VerificationError, match="1 trusted signer"):
        app.verify_and_package(url, c2, None)


def test_unsigned_commit_with_two_signed_tags_passes(world):
    app, url, (c1, c2, c3) = world
    commit, signers, _ = app.verify_and_package(url, "main", None)
    assert commit == c3 and set(signers) == {"alice", "bob"}
    assert all(e.startswith("tag ") for ev in signers.values() for e in ev)  # commit itself unsigned


def test_rollback_blocked(world):
    app, url, (c1, c2, c3) = world
    with pytest.raises(app.VerificationError, match="rollback"):
        app.verify_and_package(url, c1, c3)


def test_parse_validsig_rejects_bad():
    app = load_updater()
    assert app.parse_validsig("[GNUPG:] BADSIG ABC alice\n") is None
    assert app.parse_validsig("[GNUPG:] VALIDSIG A 2026 1 0 4 0 22 10 00 PRIMARY\n") is None  # no GOODSIG
