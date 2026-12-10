"""
Bonus #1 — a second Lambda that updates the code of the role broker,
but ONLY from a git commit that at least two trusted contributors have signed.

Git lets a commit carry exactly one signature, so "signed by two contributors" is modelled as:

    signers(commit) = { signer of the commit itself }
                    ∪ { signer of every signed annotated tag that points at that commit }

and we require  |distinct trusted contributors in signers(commit)| >= REQUIRED_SIGNERS.

Workflow for the team:
    alice:  git commit -S -m "change"            # signed commit (contributor #1)
    bob:    git tag -s approve/bob/<short-sha> <sha> -m "LGTM"   # signed tag (contributor #2)
            git push origin main --tags

The trust root (contributors' public keys) is baked into the Lambda image under
trusted_keys/<contributor>.asc — NOT read from the repository, otherwise an attacker who can
push to the repo could simply add their own keys.

Event (all optional):
    {"ref": "main"}                    # branch, tag or commit SHA to deploy (default DEFAULT_REF)
    {"dry_run": true}                  # verify only, don't deploy
"""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import boto3

REPO_URL = os.environ.get("REPO_URL", "")
DEFAULT_REF = os.environ.get("DEFAULT_REF", "main")
SOURCE_DIR = os.environ.get("SOURCE_DIR", "lambda/access_broker").strip("/")
TARGET_FUNCTION = os.environ.get("TARGET_FUNCTION", "")
REQUIRED_SIGNERS = int(os.environ.get("REQUIRED_SIGNERS", "2"))
ALLOW_ROLLBACK = os.environ.get("ALLOW_ROLLBACK", "false").lower() == "true"
GIT_TOKEN_SECRET = os.environ.get("GIT_TOKEN_SECRET", "")  # optional, for private repos
KEYS_DIR = Path(os.environ.get("KEYS_DIR", Path(__file__).parent / "trusted_keys"))
COMMIT_TAG_KEY = "git-commit"


class VerificationError(Exception):
    pass


def run(cmd, cwd=None, env=None, check=True):
    # Ignore any system/global git config so nothing outside this function influences verification.
    env = {
        **(env or os.environ),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
    }
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=False)
    if check and p.returncode != 0:
        raise RuntimeError(
            f"{' '.join(cmd[:3])}... failed: {p.stderr.decode(errors='replace')[-800:]}"
        )
    return p


# --------------------------------------------------------------------------- keys
def load_trusted_keys(gnupghome: str) -> dict:
    """Import every trusted_keys/<contributor>.asc. Returns {fingerprint: contributor}.
    Subkey fingerprints map to the same contributor, so signing subkeys work too."""
    env = {**os.environ, "GNUPGHOME": gnupghome}
    # gnupg2-minimal on Lambda ships no gpg-agent. Importing public keys and verifying
    # signatures never need the agent (only secret keys do), so tell gpg not to start it.
    # Written to gpg.conf so it also applies when git itself calls gpg for verify-commit/tag.
    Path(gnupghome, "gpg.conf").write_text("no-autostart\n")
    fpr_to_name = {}
    files = sorted(KEYS_DIR.glob("*.asc"))
    if not files:
        raise VerificationError(f"no trusted keys found in {KEYS_DIR}")
    for f in files:
        name = f.stem
        run(["gpg", "--batch", "--quiet", "--import", str(f)], env=env)
        out = run(
            ["gpg", "--batch", "--with-colons", "--show-keys", str(f)], env=env
        ).stdout.decode()
        for line in out.splitlines():
            if line.startswith("fpr:"):
                fpr_to_name[line.split(":")[9].upper()] = name
    return fpr_to_name


def parse_validsig(status_output: str) -> str | None:
    """From gpg --status-fd output, return the PRIMARY key fingerprint of a good signature,
    or None if the signature isn't good. Any BADSIG / ERRSIG / EXPKEYSIG / REVKEYSIG fails.
    """
    good, primary = False, None
    for line in status_output.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] != "[GNUPG:]":
            continue
        kw = parts[1]
        if kw in ("BADSIG", "ERRSIG", "EXPKEYSIG", "REVKEYSIG", "EXPSIG"):
            return None
        if kw == "GOODSIG":
            good = True
        if kw == "VALIDSIG" and len(parts) >= 12:
            primary = parts[11].upper()  # VALIDSIG <fpr> ... <primary-key-fpr>
    return primary if good else None


# --------------------------------------------------------------------------- git
def signers_of(repo: str, commit: str, gnupghome: str, trusted: dict) -> dict:
    """Return {contributor: [evidence, ...]} for trusted signatures on `commit`."""
    env = {**os.environ, "GNUPGHOME": gnupghome}
    found: dict[str, list[str]] = {}

    def record(fpr, evidence):
        if fpr and fpr in trusted:
            found.setdefault(trusted[fpr], []).append(evidence)

    # 1) the commit's own signature
    p = run(["git", "verify-commit", "--raw", commit], cwd=repo, env=env, check=False)
    record(parse_validsig(p.stderr.decode(errors="replace")), f"commit {commit[:12]}")

    # 2) signed annotated tags pointing at the commit
    refs = run(
        [
            "git",
            "for-each-ref",
            "refs/tags",
            "--format=%(objecttype) %(*objectname) %(refname)",
        ],
        cwd=repo,
    ).stdout.decode()
    for line in refs.splitlines():
        objtype, peeled, refname = (line.split(" ", 2) + ["", ""])[:3]
        if objtype != "tag" or peeled != commit:
            continue
        p = run(["git", "verify-tag", "--raw", refname], cwd=repo, env=env, check=False)
        record(parse_validsig(p.stderr.decode(errors="replace")), f"tag {refname}")
    return found


def clone(url: str, dest: str):
    token = _git_token()
    cmd = ["git"]
    if token:
        # pass the token as an HTTP header instead of embedding it in the URL (keeps it out of .git/config)
        import base64

        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        cmd += ["-c", f"http.extraHeader=Authorization: Basic {basic}"]
    run(cmd + ["clone", "--quiet", "--no-checkout", url, dest])
    run(cmd + ["fetch", "--quiet", "--tags", "--force", "origin"], cwd=dest)


def _git_token() -> str:
    if not GIT_TOKEN_SECRET:
        return ""
    sm = boto3.client("secretsmanager")
    return sm.get_secret_value(SecretId=GIT_TOKEN_SECRET)["SecretString"].strip()


def build_zip(repo: str, commit: str) -> bytes:
    """Zip SOURCE_DIR exactly as it is in the verified commit (git archive reads the object
    store, not a working tree, so nothing unverified can sneak in)."""
    p = run(["git", "archive", "--format=zip", f"{commit}:{SOURCE_DIR}"], cwd=repo)
    data = p.stdout
    if len(data) < 22:
        raise VerificationError(f"{SOURCE_DIR} is empty in {commit}")
    return data


# --------------------------------------------------------------------------- handler
def verify_and_package(repo_url: str, ref: str, current_commit: str | None):
    work = tempfile.mkdtemp(dir="/tmp")
    try:
        gnupghome = os.path.join(work, "gnupg")
        os.mkdir(gnupghome, 0o700)
        trusted = load_trusted_keys(gnupghome)

        repo = os.path.join(work, "repo")
        clone(repo_url, repo)
        commit = (
            run(["git", "rev-parse", "--verify", f"{ref}^{{commit}}"], cwd=repo)
            .stdout.decode()
            .strip()
        )

        signers = signers_of(repo, commit, gnupghome, trusted)
        if len(signers) < REQUIRED_SIGNERS:
            raise VerificationError(
                f"commit {commit} has {len(signers)} trusted signer(s) {sorted(signers)}; "
                f"{REQUIRED_SIGNERS} required"
            )

        if current_commit and not ALLOW_ROLLBACK and current_commit != commit:
            # Refuse to deploy an older (but validly signed) commit — prevents rollback attacks
            p = run(
                ["git", "merge-base", "--is-ancestor", current_commit, commit],
                cwd=repo,
                check=False,
            )
            if p.returncode != 0:
                raise VerificationError(
                    f"{commit} does not descend from deployed commit {current_commit} (rollback blocked)"
                )

        return commit, signers, build_zip(repo, commit)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def handler(event, context):
    event = event or {}
    ref = str(event.get("ref") or DEFAULT_REF)
    lam = boto3.client("lambda")
    fn = lam.get_function(FunctionName=TARGET_FUNCTION)
    fn_arn = fn["Configuration"]["FunctionArn"]
    current = (fn.get("Tags") or {}).get(COMMIT_TAG_KEY)

    try:
        commit, signers, zip_bytes = verify_and_package(REPO_URL, ref, current)
    except VerificationError as e:
        print(json.dumps({"result": "REJECTED", "ref": ref, "reason": str(e)}))
        return {"result": "REJECTED", "ref": ref, "reason": str(e)}

    summary = {"commit": commit, "signers": signers, "zip_bytes": len(zip_bytes)}
    if event.get("dry_run"):
        return {"result": "VERIFIED (dry run)", **summary}

    resp = lam.update_function_code(
        FunctionName=TARGET_FUNCTION, ZipFile=zip_bytes, Publish=True
    )
    lam.tag_resource(Resource=fn_arn, Tags={COMMIT_TAG_KEY: commit})
    result = {
        "result": "DEPLOYED",
        "version": resp.get("Version"),
        "code_sha256": resp.get("CodeSha256"),
        **summary,
    }
    print(json.dumps(result))
    return result
