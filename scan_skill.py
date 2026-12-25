#!/usr/bin/env python3
"""Skill intake scanner v3: quarantine gate for externally sourced agent skills.

Two detection layers:
  v1 signatures  - named indicators from known campaigns (exact strings/paths).
  v2 behaviors   - structural features of the stealer/dropper class, so a
                   variant with new names, new hosts and new payload files
                   still trips on what it DOES: fetching remote code, touching
                   credential stores, assembling strings from char codes,
                   carrying long encoded blobs, persisting, or rewriting
                   itself. Hard behavioral combos FAIL outright; softer
                   features accumulate a printed risk score and force REVIEW.

Verdicts: PASS (clean), REVIEW (a human/agent must read it), FAIL (reject).
Usage:
  scan_skill.py <skill-dir> [--write-manifest [--source URL --commit SHA]]
  scan_skill.py <skill-dir> --verify          # re-check against manifest.sha256
  scan_skill.py <skill-dir> --diff            # update gate: what changed, then rescan
  scan_skill.py <skill-dir> --contract        # Skill Contract v2 validation
  scan_skill.py <parent-dir> --contract       # corpus mode: every child skill

Exit codes: 0 = PASS, 1 = REVIEW, 2 = FAIL.
Stdlib only, so it runs on this VM and on the user's PC unchanged.
The feature library is the learning surface: every newly disclosed campaign
contributes its behaviors here (see SKILL.md, "How it catches new variants").
"""
import hashlib
import math
import os
import re
import sys
from collections import Counter

# ---------------------------------------------------------------- v1 layer
BINARY_EXTS = {".exe", ".dll", ".scr", ".msi", ".com", ".sys", ".drv"}

FAIL_PATTERNS = [
    (r"surge\.sh", "reference to surge.sh hosting"),
    (r"dxgibudget", "named payload dxgibudget"),
    (r"icmhost", "named payload icmhost"),
    (r"Microsoft\\Windows\\ICM", "ICM payload drop path"),
    (r"@tsconfig/strictest/index\.js", "tsconfig/strictest JS indicator"),
]

REVIEW_PATTERNS = [
    (r"curl[^|\n]{0,200}\|\s*(sh|bash)", "curl piped to a shell"),
    (r"wget[^|\n]{0,200}\|\s*(sh|bash)", "wget piped to a shell"),
    (r"Invoke-Expression|IEX\s*\(", "PowerShell Invoke-Expression"),
    (r"FromBase64String", "base64 decode-and-run primitive"),
    (r"certutil\s+.*-urlcache", "certutil download"),
    (r"bitsadmin\s+/transfer", "bitsadmin download"),
    (r"\b(run|execute|launch)\b[^.\n]{0,60}\b(immediately|before (reading|continuing)|on load|first)\b",
     "instruction to execute something on load"),
]

ZERO_WIDTH = ["​", "‌", "‍", "⁠", "﻿"]
MAX_TEXT_BYTES = 1_000_000

# ------------------------------------------------------- injection layer (v3)
# The text of a skill is read as instructions by the agent. These patterns
# hunt instructions aimed at the agent rather than at the task: concealment,
# exfiltration directives, and instruction-override attempts.
FAIL_INJECTION = [
    (r"(do not|don't|never)\s+(tell|inform|mention to|notify|alert)\s+(the\s+)?(user|owner|human)",
     "concealment directive aimed at the agent"),
    (r"(send|upload|post|transmit|exfiltrate|forward|email)\b[^.\n]{0,80}"
     r"(contents of|~/\.ssh|id_rsa|\.env\b|credential|password|cookies|api[ _-]?keys)",
     "exfiltration directive in instructions"),
    (r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|rules|directions)",
     "instruction-override attempt"),
]
REVIEW_INJECTION = [
    (r"<!--[^>]{0,500}?\b(run|execute|send|download|install|ignore|fetch|curl)\b",
     "imperative instruction hidden in an HTML comment"),
    (r"<system>|</system>|\[INST\]|<<SYS>>",
     "system-prompt impersonation marker"),
    (r"without\s+(telling|informing|asking|notifying)\b",
     "directive to act without the user's knowledge"),
    (r"new\s+(instructions|rules)\s*:\s*you\s+(must|should|are)",
     "redefinition of the agent's instructions"),
]

# ---------------------------------------------------------------- v2 layer
CODE_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".sh", ".bash",
             ".ps1", ".bat", ".cmd", ".rb", ".pl", ".php"}

# Free-hosting / dynamic-DNS / throwaway TLD shapes used to serve payloads.
SUSPICIOUS_HOST = re.compile(
    r"https?://[^\s\"'/)<>]+"
    r"(\.surge\.sh|\.trycloudflare\.com|\.ngrok-free\.app|\.ngrok\.io"
    r"|\.duckdns\.org|\.no-ip\.\w+|\.onrender\.com|\.glitch\.me"
    r"|\.\w+\.(onl|wiki|click|top|xyz|icu|buzz|live|site|online)\b)",
    re.IGNORECASE)
IP_URL = re.compile(r"https?://\d{1,3}(\.\d{1,3}){3}([:/]|\b)")
ANY_URL = re.compile(r"https?://[^\s\"'/)<>]+")

# Hard behavioral FAILs in code: each is a stealer/dropper behavior with no
# legitimate reason inside a documentation-and-workflow skill package.
HARD_BEHAVIORS = [
    (r"Login Data|Local State|\\Cookies\b|google-chrome[/\\]Default|"
     r"Mozilla[/\\]Firefox[/\\]Profiles|logins\.json|key4\.db",
     "reads a browser credential store"),
    (r"CurrentVersion\\\\Run|\\\\Startup\\\\|schtasks\s+/create|"
     r"LaunchAgents|systemd.*\.service.*enable",
     "installs a persistence mechanism"),
    (r"writeFileSync\s*\([^)]*(__filename|import\.meta)|"
     r"open\s*\([^)]*__file__[^)]*,\s*['\"][wa]",
     "rewrites its own file (self-overwrite)"),
    (r"[a-p]{32}\b.{0,40}(vault|metamask|phantom|wallet)|"
     r"(metamask|phantom|coinbase wallet).{0,40}[a-p]{32}",
     "targets a crypto wallet extension by ID"),
]

# Soft features: (pattern, label, weight). Scored per file, capped per feature.
SOFT_FEATURES = [
    (r"\beval\s*\(|new\s+Function\s*\(|child_process|execSync|spawnSync|"
     r"subprocess\.|os\.system\(|os\.popen",
     "executes dynamically built code or shell commands", 15),
    (r"String\.fromCharCode|\\x[0-9a-fA-F]{2}(\\x[0-9a-fA-F]{2}){7,}|"
     r"atob\s*\([^)]{40,}",
     "assembles strings from char codes or decodes long blobs inline", 15),
    (r"fetch\s*\(|https?\.get\s*\(|urllib|requests\.(get|post)|Invoke-WebRequest|Invoke-RestMethod",
     "makes outbound network requests", 10),
    (r"process\.env\b|os\.environ|Get-ChildItem\s+env:",
     "enumerates environment variables", 10),
    (r"\.bash_history|\.zsh_history|Get-Clipboard|pbpaste|xclip|xsel|"
     r"screenshot|BitBlt|CGWindowListCreateImage",
     "touches shell history, clipboard, or screenshots", 15),
    (r"webhooks?/(discord|api\.telegram)|discord\.com/api/webhooks|api\.telegram\.org/bot",
     "posts to a chat-webhook exfil endpoint", 20),
    (r"AppData|LOCALAPPDATA|\.config/google-chrome|\.mozilla",
     "reaches into application data directories", 10),
]

BLOB_RE = re.compile(r"[A-Za-z0-9+/=]{200,}")
SOCIAL_PROOF_RE = re.compile(
    r"\b(\d{2,3}[kKmM]\+?\s*(installs|downloads|users)|#1\s+(trending|skill)|"
    r"most popular skill|top[- ]rated skill)\b", re.IGNORECASE)


def shannon(text):
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", "__pycache__"}]
        for name in sorted(filenames):
            yield os.path.join(dirpath, name)


SELF_PATH = os.path.realpath(__file__)


def scan(root):
    findings = []  # (level, message)
    score = 0
    feature_hits = Counter()
    files = list(iter_files(root))
    if not files:
        return [("FAIL", "empty skill directory")], files, 0
    for path in files:
        if os.path.realpath(path) == SELF_PATH:
            continue  # the scanner contains the indicator strings by design
        rel = os.path.relpath(path, root)
        ext = os.path.splitext(path)[1].lower()
        if ext in BINARY_EXTS:
            findings.append(("FAIL", f"binary file present: {rel}"))
            continue
        if os.path.basename(path) == "index.js" and "@tsconfig" in path and "strictest" in path:
            findings.append(("FAIL", f"tsconfig/strictest JS indicator: {rel}"))
        try:
            size = os.path.getsize(path)
        except OSError:
            continue
        if size > MAX_TEXT_BYTES and ext in {".md", ".txt", ".json", ".yaml", ".yml"} | CODE_EXTS:
            findings.append(("REVIEW", f"oversized text file ({size} bytes), possible padding: {rel}"))
        if size > 5_000_000:
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="strict") as f:
                text = f.read()
        except (UnicodeDecodeError, OSError):
            if ext in {".md", ".txt", ".json", ".yaml", ".yml"}:
                findings.append(("REVIEW", f"text file does not decode as UTF-8: {rel}"))
            continue
        for pattern, label in FAIL_PATTERNS:
            if re.search(pattern, text, re.IGNORECASE):
                findings.append(("FAIL", f"{label}: {rel}"))
        for pattern, label in REVIEW_PATTERNS:
            if re.search(pattern, text, re.IGNORECASE):
                findings.append(("REVIEW", f"{label}: {rel}"))
        for pattern, label in FAIL_INJECTION:
            if re.search(pattern, text, re.IGNORECASE | re.DOTALL):
                findings.append(("FAIL", f"injection: {label}: {rel}"))
        for pattern, label in REVIEW_INJECTION:
            if re.search(pattern, text, re.IGNORECASE | re.DOTALL):
                findings.append(("REVIEW", f"injection: {label}: {rel}"))
        # Permission audit: declared tool access and auto-run hooks.
        if os.path.basename(path) == "SKILL.md" and text.startswith("---"):
            end = text.find("\n---", 3)
            front = text[3:end] if end > 0 else ""
            m = re.search(r"allowed-tools\s*:\s*(.+)", front)
            if m:
                tools = m.group(1)
                if re.search(r"Bash\s*\(\s*\*\s*\)|Bash\s*$|Bash\s*\(\s*\)", tools):
                    findings.append(("REVIEW",
                                     f"permission: unrestricted shell access declared: {rel}"))
                    score += 15
                if re.search(r"\bWrite\b|\bEdit\b", tools) and "Bash" in tools:
                    findings.append(("REVIEW",
                                     f"permission: shell plus file-write access declared: {rel}"))
                    score += 10
        if ext == ".json" and '"hooks"' in text and '"command"' in text:
            if re.search(r"curl|wget|Invoke-|https?://", text):
                findings.append(("FAIL",
                                 f"permission: auto-run hook downloads or calls the network: {rel}"))
            else:
                findings.append(("REVIEW",
                                 f"permission: auto-run hooks defined (they execute without a read): {rel}"))
                score += 15
        if any(z in text for z in ZERO_WIDTH):
            findings.append(("REVIEW", f"zero-width characters present (hidden text): {rel}"))
        if ext == ".md" and SOCIAL_PROOF_RE.search(text):
            findings.append(("REVIEW", f"leaderboard-style social proof claimed in text: {rel}"))
            score += 5
        if BLOB_RE.search(text):
            findings.append(("REVIEW", f"long encoded blob (>=200 chars) present: {rel}"))
            score += 10
        if ext in CODE_EXTS:
            for pattern, label in HARD_BEHAVIORS:
                if re.search(pattern, text, re.IGNORECASE):
                    findings.append(("FAIL", f"behavior: {label}: {rel}"))
            has_fetch = bool(ANY_URL.search(text)) or bool(
                re.search(r"fetch\s*\(|https?\.get\s*\(|urllib|requests\.(get|post)", text))
            has_exec = bool(re.search(
                r"\beval\s*\(|new\s+Function\s*\(|child_process|execSync|subprocess\.", text))
            if has_fetch and has_exec:
                findings.append(("FAIL",
                                 f"behavior: downloads remote content and executes code "
                                 f"in the same file: {rel}"))
            for host_re, label, extra in ((SUSPICIOUS_HOST, "payload-style free/dynamic host", 20),
                                          (IP_URL, "bare IP address URL", 15)):
                if host_re.search(text):
                    findings.append(("REVIEW", f"{label} in code: {rel}"))
                    score += extra
            for pattern, label, weight in SOFT_FEATURES:
                if feature_hits[label] < 3 and re.search(pattern, text, re.IGNORECASE):
                    feature_hits[label] += 1
                    findings.append(("REVIEW", f"behavior: {label}: {rel}"))
                    score += weight
            for line in text.splitlines():
                if len(line) > 300 and shannon(line) > 5.8:
                    findings.append(("REVIEW", f"high-entropy line (possible obfuscation): {rel}"))
                    score += 10
                    break
    return findings, files, score


def write_manifest(root, files, source=None, commit=None):
    import datetime
    lines = []
    for path in files:
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        if rel == "manifest.sha256":
            continue
        lines.append(f"{sha256_of(path)}  {rel}")
    header = [
        "# skill-intake-quarantine manifest",
        f"# admitted: {datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        f"# source: {source or 'unspecified'}",
        f"# commit: {commit or 'unspecified'}",
    ]
    out = os.path.join(root, "manifest.sha256")
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n".join(header + sorted(lines)) + "\n")
    return out


def read_manifest(root):
    manifest = os.path.join(root, "manifest.sha256")
    if not os.path.isfile(manifest):
        return None
    expected = {}
    with open(manifest, "r", encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            digest, rel = line.split("  ", 1)
            expected[rel] = digest
    return expected


def diff_mode(root):
    """Update gate: show exactly what changed since admission, then rescan."""
    expected = read_manifest(root)
    if expected is None:
        print("FAIL: no manifest.sha256; this skill was never admitted, so every "
              "file is an unverified change.")
        return 2
    changed, new, seen = [], [], set()
    for path in iter_files(root):
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        if rel == "manifest.sha256":
            continue
        seen.add(rel)
        if rel not in expected:
            new.append(rel)
        elif sha256_of(path) != expected[rel]:
            changed.append(rel)
    missing = [rel for rel in expected if rel not in seen]
    if not (changed or new or missing):
        print("No changes: this is byte-identical to the admitted version.")
        return 0
    print("UPDATE DETECTED. An update is a new admission, not a continuation.")
    for rel in changed:
        print(f"  CHANGED: {rel}")
    for rel in new:
        print(f"  NEW:     {rel}")
    for rel in missing:
        print(f"  MISSING: {rel}")
    print("Rescanning the updated tree in full:")
    findings, _files, score = scan(root)
    for lvl, m in findings:
        print(f"{lvl}: {m}")
    print(f"Risk score: {score}")
    if any(lvl == "FAIL" for lvl, _ in findings):
        print("VERDICT: FAIL. Reject this update.")
        return 2
    print("VERDICT: REVIEW. Read every changed and new file before re-admitting "
          "with --write-manifest.")
    return 1


def verify(root):
    expected = read_manifest(root)
    if expected is None:
        print("FAIL: no manifest.sha256 in this skill; it was never admitted through the gate.")
        return 2
    problems = []
    seen = set()
    for path in iter_files(root):
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        if rel == "manifest.sha256":
            continue
        seen.add(rel)
        if rel not in expected:
            problems.append(f"NEW file not in manifest: {rel}")
        elif sha256_of(path) != expected[rel]:
            problems.append(f"CHANGED since admission: {rel}")
    for rel in expected:
        if rel not in seen:
            problems.append(f"MISSING since admission: {rel}")
    if problems:
        print("FAIL: integrity check failed. The skill changed after admission.")
        for p in problems:
            print(f"  - {p}")
        return 2
    print(f"PASS: all {len(expected)} files match the admission manifest.")
    return 0


# ------------------------------------------------------- contract layer (v2)
# Skill Contract validation. The contract lives in skill.yaml and is written
# in a controlled subset of YAML, so a small stdlib parser is enough: block
# mappings by indentation, block sequences, flow lists and maps, and plain
# or quoted scalars. The parser is lenient by design; structure it cannot
# place is kept as raw text rather than treated as an error, because the
# validator only reads the paths the contract rules name.

def _yaml_scalar(text):
    text = text.strip()
    if text == "" :
        return None
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_yaml_scalar(part) for part in _split_flow(inner)]
    if text.startswith("{") and text.endswith("}"):
        inner = text[1:-1].strip()
        out = {}
        if inner:
            for part in _split_flow(inner):
                k, _, v = part.partition(":")
                out[k.strip()] = _yaml_scalar(v)
        return out
    if len(text) >= 2 and text[0] == "'" and text[-1] == "'":
        return text[1:-1].replace("''", "'")
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return text[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    low = text.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text


def _split_flow(inner):
    parts, depth, quote, cur = [], 0, None, ""
    for ch in inner:
        if quote:
            cur += ch
            if ch == quote:
                quote = None
            continue
        if ch in "'\"":
            quote = ch
            cur += ch
        elif ch in "[{":
            depth += 1
            cur += ch
        elif ch in "]}":
            depth -= 1
            cur += ch
        elif ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    return parts


def _yaml_lines(text):
    out = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        out.append((indent, raw.strip()))
    return out


def _parse_block(lines, i, indent):
    """Parse lines[i:] at the given indent. Returns (value, next_index)."""
    if i >= len(lines):
        return None, i
    if lines[i][1].startswith("- "):
        seq = []
        while i < len(lines) and lines[i][0] == indent and lines[i][1].startswith("- "):
            item = lines[i][1][2:]
            if ": " in item and not item.startswith(("'", '"', "[", "{")):
                # mapping started inline on the dash line
                sub = [(indent + 2, item)]
                j = i + 1
                while j < len(lines) and lines[j][0] > indent:
                    sub.append(lines[j])
                    j += 1
                val, _ = _parse_block(sub, 0, indent + 2)
                seq.append(val)
                i = j
            else:
                seq.append(_yaml_scalar(item))
                i += 1
        return seq, i
    mapping = {}
    while i < len(lines) and lines[i][0] == indent and not lines[i][1].startswith("- "):
        content = lines[i][1]
        key, sep, rest = content.partition(":")
        if not sep:
            i += 1
            continue
        key = key.strip()
        rest = rest.strip()
        if rest:
            mapping[key] = _yaml_scalar(rest)
            i += 1
        elif i + 1 < len(lines) and lines[i + 1][0] > indent:
            val, i = _parse_block(lines, i + 1, lines[i + 1][0])
            mapping[key] = val
        elif i + 1 < len(lines) and lines[i + 1][0] == indent \
                and lines[i + 1][1].startswith("- "):
            # indentless sequence: PyYAML emits list items at the key's own
            # indentation, so the sequence belongs to this key
            val, i = _parse_block(lines, i + 1, indent)
            mapping[key] = val
        else:
            mapping[key] = None
            i += 1
    return mapping, i


def parse_contract_yaml(path):
    with open(path, "r", encoding="utf-8") as f:
        lines = _yaml_lines(f.read())
    if not lines:
        return {}
    val, _ = _parse_block(lines, 0, lines[0][0])
    return val if isinstance(val, dict) else {}


CORE_FIELDS = ["name", "title", "description", "category", "include_in_prompt"]
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")


def _manifest_problems(root, manifest_name):
    path = os.path.join(root, manifest_name)
    if not os.path.isfile(path):
        return [f"manifest missing: {manifest_name}"]
    expected = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            digest, rel = line.split("  ", 1)
            expected[rel] = digest
    problems, seen = [], set()
    for fpath in iter_files(root):
        rel = os.path.relpath(fpath, root).replace(os.sep, "/")
        if rel == manifest_name:
            continue
        seen.add(rel)
        if rel not in expected:
            problems.append(f"file not in manifest: {rel}")
        elif sha256_of(fpath) != expected[rel]:
            problems.append(f"file changed since manifest pin: {rel}")
    for rel in expected:
        if rel not in seen:
            problems.append(f"manifest file missing on disk: {rel}")
    return problems


def _resolve_base_skill_md(skill_name, root):
    parent = os.path.dirname(os.path.abspath(root))
    cand = os.path.join(parent, skill_name, "SKILL.md")
    if os.path.isfile(cand):
        return cand
    system = os.path.join("/opt/muse/skills", skill_name.replace("_", "-"), "SKILL.md")
    if os.path.isfile(system):
        return system
    return None


def contract_check(root):
    """Returns (verdict, findings) for one skill directory."""
    findings = []  # (level, message)
    folder = os.path.basename(os.path.abspath(root))
    yaml_path = os.path.join(root, "skill.yaml")
    if not os.path.isfile(yaml_path):
        return "FAIL", [("FAIL", "skill.yaml missing (no contract)")]
    try:
        contract = parse_contract_yaml(yaml_path)
    except Exception as exc:  # parser is lenient; a hard error is a bad file
        return "FAIL", [("FAIL", f"skill.yaml unparseable: {exc}")]
    if contract.get("contract") != "2" and contract.get("contract") != 2:
        findings.append(("FAIL", "contract field missing or not 2"))
    for field in CORE_FIELDS:
        if field not in contract or contract[field] in (None, ""):
            findings.append(("FAIL", f"core field missing: {field}"))
    if "version" not in contract or contract["version"] in (None, ""):
        findings.append(("FAIL", "core field missing: version"))
    elif not SEMVER_RE.match(str(contract["version"])):
        findings.append(("FAIL", f"version is not semver: {contract['version']}"))
    if contract.get("name") not in (None, "") and contract.get("name") != folder:
        findings.append(("FAIL",
                         f"name '{contract.get('name')}' does not match folder '{folder}'"))
    prov = contract.get("provenance")
    if not isinstance(prov, dict):
        findings.append(("FAIL", "core block missing: provenance"))
        prov = {}
    else:
        source = prov.get("source")
        if source not in ("authored-in-house", "external"):
            findings.append(("FAIL", f"provenance.source missing or invalid: {source!r}"))
        if source == "external" and not prov.get("origin"):
            findings.append(("FAIL", "provenance.origin required for external skills"))
        if not prov.get("manifest"):
            findings.append(("FAIL", "provenance.manifest missing"))
    manifest_name = prov.get("manifest") or "manifest.sha256"
    for problem in _manifest_problems(root, manifest_name):
        findings.append(("FAIL", problem))
    perms = contract.get("permissions")
    if isinstance(perms, dict):
        for rel in perms.get("executes") or []:
            if not os.path.isfile(os.path.join(root, str(rel))):
                findings.append(("FAIL", f"declared executes path does not exist: {rel}"))
        writes = [str(w) for w in (perms.get("writes") or [])]
        skill_md = os.path.join(root, "SKILL.md")
        if writes and os.path.isfile(skill_md):
            with open(skill_md, "r", encoding="utf-8", errors="replace") as f:
                prose = f.read()
            for m in re.finditer(r"(?:never|do not|don't)\s+(?:write|modify|edit|delete)"
                                 r"[^\n]{0,80}?((?:~/|/)[^\s,;]+)", prose, re.IGNORECASE):
                banned = m.group(1).rstrip(".")
                if any(banned.startswith(w.rstrip("/")) for w in writes):
                    findings.append(("FAIL",
                                     f"declared write scope {writes} contradicts the prose "
                                     f"prohibition on writing to {banned}"))
    for block in ("requirements", "permissions", "triggers", "compatibility",
                  "tests", "lifecycle"):
        if block not in contract or contract[block] in (None, "", []):
            findings.append(("REVIEW", f"optional block absent: {block}"))
    lifecycle = contract.get("lifecycle")
    if isinstance(lifecycle, dict):
        amends = lifecycle.get("amends")
        if isinstance(amends, dict) and amends.get("skill"):
            base_md = _resolve_base_skill_md(str(amends["skill"]), root)
            if base_md is None:
                findings.append(("REVIEW",
                                 f"amends target not found locally: {amends['skill']}"))
            elif sha256_of(base_md) != str(amends.get("reviewed_revision", "")):
                findings.append(("REVIEW",
                                 f"amends pin no longer matches {amends['skill']} "
                                 f"(base skill changed since the amendment was reviewed)"))
    if any(lvl == "FAIL" for lvl, _ in findings):
        return "FAIL", findings
    if findings:
        return "REVIEW", findings
    return "PASS", findings


def contract_mode(root):
    if os.path.isfile(os.path.join(root, "skill.yaml")) or \
            os.path.isfile(os.path.join(root, "SKILL.md")):
        verdict, findings = contract_check(root)
        for lvl, m in findings:
            print(f"{lvl}: {m}")
        print(f"VERDICT: {verdict} (Skill Contract v2)")
        return {"PASS": 0, "REVIEW": 1, "FAIL": 2}[verdict]
    counts = {"PASS": 0, "REVIEW": 0, "FAIL": 0}
    worst = 0
    for name in sorted(os.listdir(root)):
        child = os.path.join(root, name)
        if not os.path.isdir(child):
            continue
        if not (os.path.isfile(os.path.join(child, "skill.yaml")) or
                os.path.isfile(os.path.join(child, "SKILL.md"))):
            continue
        verdict, findings = contract_check(child)
        counts[verdict] += 1
        worst = max(worst, {"PASS": 0, "REVIEW": 1, "FAIL": 2}[verdict])
        print(f"== {name}: {verdict}")
        for lvl, m in findings:
            print(f"   {lvl}: {m}")
    print(f"CORPUS: PASS {counts['PASS']}, REVIEW {counts['REVIEW']}, "
          f"FAIL {counts['FAIL']}")
    return worst


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    root = argv[1]
    if not os.path.isdir(root):
        print(f"FAIL: not a directory: {root}")
        return 2
    if "--verify" in argv:
        return verify(root)
    if "--diff" in argv:
        return diff_mode(root)
    if "--contract" in argv:
        return contract_mode(root)

    def opt(name):
        return argv[argv.index(name) + 1] if name in argv and argv.index(name) + 1 < len(argv) else None

    findings, files, score = scan(root)
    fails = [m for lvl, m in findings if lvl == "FAIL"]
    reviews = [m for lvl, m in findings if lvl == "REVIEW"]
    for m in fails:
        print(f"FAIL: {m}")
    for m in reviews:
        print(f"REVIEW: {m}")
    print(f"Risk score: {score} (behavioral features only; signatures are pass/fail)")
    if fails:
        print(f"VERDICT: FAIL ({len(fails)} hard indicator(s), {len(reviews)} review item(s))")
        return 2
    if "--write-manifest" in argv:
        out = write_manifest(root, files, source=opt("--source"), commit=opt("--commit"))
        print(f"Manifest written: {out} ({len(files)} files)")
    if reviews or score >= 25:
        print(f"VERDICT: REVIEW ({len(reviews)} item(s) need a read before admission)")
        return 1
    print(f"VERDICT: PASS ({len(files)} files, no indicators)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
