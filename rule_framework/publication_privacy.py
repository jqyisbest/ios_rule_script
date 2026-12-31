"""Check an Actions publication candidate without disclosing its private data."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import unicodedata


ROOT_COMMIT = "67e3e6b5d5eaa849cbf5085af915d58e335bd921"
STATE_FILES = {b".rule-framework-actions.json", b".rule-framework-sources.json"}
OWNER = "jqyisbest"
IDENTITY = re.compile(rb"jqyisbest <> [0-9]+ [+-][0-9]{4}")
EMAIL = re.compile(r"[\w.+%-]{1,64}@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}", re.I)
PROFILE = re.compile(
    r"(?:[a-z]:/+users|file:/+(?:users|home)|(?<![\w:/])/(?:users|home))/+[^\s/]+", re.I,
)
ATTRIBUTION = re.compile(
    r"(?:^[ \t]*(?:[#/*!;>-]+[ \t]*)?|[{,][ \t]*(?=[\"']))(?:@author[ \t]+|"
    r"""['"]?(?:@?author|maintainer|co-authored-by|signed-off-by|作者|维护者|真实姓名|姓名)"""
    r"""['"]?[ \t]*[:=][ \t]*)['"]?([^\s'",;]+)""", re.I | re.M,
)


def normalized(text):
    return unicodedata.normalize("NFKC", text).casefold()


def protected_names(value):
    try:
        values = json.loads(value)
    except (TypeError, ValueError):
        raise ValueError("missing or malformed privacy settings") from None
    if not isinstance(values, list) or not values:
        raise ValueError("empty privacy settings")
    patterns = []
    for name in values:
        if not isinstance(name, str) or not name.strip() or normalized(name.strip()) == OWNER:
            raise ValueError("invalid privacy settings")
        value = normalized(name.strip())
        pattern = re.escape(value)
        if value.isascii():
            pattern = r"(?<![a-z0-9])" + pattern + r"(?![a-z0-9])"
        patterns.append(pattern)
    return re.compile("|".join(patterns))


def check_text(data, names, location):
    if not data:
        return
    # Remove padding in UTF-16 ASCII paths and check both byte orders for names.
    candidates = [data.replace(b"\x00", b"").decode("utf8", "replace")]
    if b"\x00" in data or data.startswith((b"\xff\xfe", b"\xfe\xff")):
        candidates.extend(data.decode(codec, "replace") for codec in ("utf-16le", "utf-16be"))
    for text in candidates:
        if "\\u" in text:
            text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda match: chr(int(match[1], 16)), text)
        text = normalized(text)
        if "@" in text and EMAIL.search(text):
            raise ValueError(f"{location}: email address")
        if PROFILE.search(text.replace("\\", "/")):
            raise ValueError(f"{location}: user directory")
        if names.search(text):
            raise ValueError(f"{location}: private name or alias")
        if any(match[1] != OWNER for match in ATTRIBUTION.finditer(text)):
            raise ValueError(f"{location}: unexpected attribution")


def check_commit(raw, names):
    headers, separator, message = raw.partition(b"\n\n")
    if not separator:
        raise ValueError("invalid commit")
    for field in (b"author ", b"committer "):
        identities = [line[len(field):] for line in headers.split(b"\n") if line.startswith(field)]
        if len(identities) != 1 or not IDENTITY.fullmatch(identities[0]):
            raise ValueError("unexpected author, committer or email")
    check_text(message, names, "commit message")


def check_additions(patch, names, oid):
    in_hunk = False
    for line in patch.split(b"\n"):
        if line.startswith(b"diff --git "):
            in_hunk = False
        elif line.startswith(b"@@ "):
            in_hunk = True
        elif in_hunk and line.startswith(b"+"):
            check_text(line[1:], names, f"{oid[:12]} content")


def git(*args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], stderr=subprocess.PIPE)


def verify_candidate(checkout, names):
    if not re.fullmatch(r"[0-9a-f]{40}", checkout):
        raise ValueError("invalid checkout revision")
    if git("rev-list", "--max-parents=0", checkout).splitlines() != [ROOT_COMMIT.encode()]:
        raise ValueError("unexpected repository history")

    candidate = git("rev-parse", "--verify", "HEAD").decode("ascii").strip()
    check_commit(git("cat-file", "commit", candidate), names)
    if candidate == checkout:
        return candidate
    # This standalone workflow can create only one ordinary commit per run.
    if git("rev-parse", candidate + "^@").splitlines() != [checkout.encode()]:
        raise ValueError("unexpected parent or merge history")

    diff = ("diff", "--no-ext-diff", "--no-textconv", "--no-renames",
            "--no-relative", "--no-color", "--ignore-submodules=none")
    paths = git(*diff, "--name-only", "-z", checkout, candidate, "--")
    for path in paths.split(b"\0"):
        if not path:
            continue
        if path not in STATE_FILES and not path.startswith((b"rule/", b"rewrite/", b"script/")):
            raise ValueError("unexpected publication path")
        check_text(path, names, "file path")
    patch = git(*diff, "--text", "--unified=0", "--output-indicator-new=+",
                checkout, candidate, "--")
    check_additions(patch, names, candidate)
    return candidate


def main():
    try:
        names = protected_names(os.environ.pop("PUBLICATION_BLOCKED_NAMES", ""))
        candidate = verify_candidate(os.environ.get("CHECKOUT_SHA", ""), names)
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="ascii") as output:
            output.write(f"commit={candidate}\n")
    except (OSError, KeyError, UnicodeError, subprocess.CalledProcessError):
        sys.exit("Publication blocked: cannot verify candidate.")
    except ValueError as error:
        sys.exit(f"Publication blocked: {error}")
    print("Publication privacy checks passed.")


if __name__ == "__main__":
    main()
