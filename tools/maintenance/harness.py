"""Deterministic evidence, scope and advisory gates for MSAL/IdWeb updates. Contains no AI or publishing."""

import argparse
import gzip
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zlib
from functools import lru_cache
from pathlib import Path, PurePosixPath


class Blocked(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Blocked(reason)


API = "https://api.github.com/repos/"
FEED = "https://api.nuget.org/v3-flatcontainer"
REG = "https://api.nuget.org/v3/registration5-gz-semver2"
MAX_EVIDENCE_BYTES = 30_000_000
# A family is its root package and every "<root>.*" package, all built from one upstream repository.
FAMILIES = {"Microsoft.Identity.Web": "AzureAD/microsoft-identity-web",
            "Microsoft.Identity.Client": "AzureAD/microsoft-authentication-library-for-dotnet"}
SCENARIOS = {"MyOrg", "Graph", "Todo", "B2C", "B2CTodo", "Sql"}
AUDIT_SDK = "7.0.410"
SHA = re.compile(r"[0-9a-f]{40}\Z")
VERSION = re.compile(r"(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2,3}\Z", re.ASCII)
REF = re.compile(r'^([ \t]*<PackageReference Include="([^"]+)" Version=")([^"]+)("[ \t]*/>[ \t]*\r?)$', re.M)
SOURCE = re.compile(r"[\w ./-]+\.(?:cs|razor|cshtml)\Z", re.ASCII)
# Source fixes may not add these, nor remove the ones in KEEP. Reviewers still judge the rest.
WEAKENING = re.compile(r"AllowAnonymous|Dangerous|RequireHttpsMetadata|Validate(?:Issuer|Audience|Lifetime)|"
                       r"SignatureValidator|RequireSignedTokens|#pragma|#if\b|Process\.Start|DllImport")
KEEP = re.compile(r"\[Authorize|UseAuthentication|UseAuthorization|AddAuthentication|RequireAuthenticatedUser|"
                  r"RequiredScope|ValidateAntiForgeryToken|UseHttpsRedirection")
SEVERITY = {"low": 1, "moderate": 2, "high": 3, "critical": 4}


def ver(text):
    require(isinstance(text, str) and VERSION.fullmatch(text), "Expected literal stable NuGet version")
    values = tuple(map(int, text.split(".")))
    return values + (0,) * (4 - len(values))


def family(pkg):
    for root in FAMILIES:
        if (pkg.lower() + ".").startswith(root.lower() + "."):
            return root
    return None


def git(*args):
    p = subprocess.run(["git", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    require(p.returncode == 0, "Git operation failed: " + args[0])
    return p.stdout


def paths(data):
    return [s.decode("utf8") for s in data.split(b"\0") if s]


def blob(sha, path):
    return git("cat-file", "blob", f"{sha}:{path}")


# --- Repository inventory ---------------------------------------------------------------------

def manifest(text):
    """Return (TFM, identity packages, other literal packages), or None if no identity package is used."""
    root = ET.fromstring(text)
    refs = root.findall(".//PackageReference")
    if not any(family(r.get("Include") or r.get("Update") or "") for r in refs):
        return None
    tfms = root.findall("./PropertyGroup/TargetFramework")
    require(len(tfms) == 1 and re.fullmatch(r"net\d+\.\d+|netstandard2\.[01]", tfms[0].text or ""),
            "Expected one literal target framework")
    require(all("Condition" not in e.attrib and e.tag not in
                ("Import", "Target", "TargetFrameworks", "RestoreSources", "RestoreAdditionalProjectSources",
                 "RestorePackagesWithLockFile", "NuGetLockFilePath", "ManagePackageVersionsCentrally")
                for e in root.iter()), "Conditional or custom restore requires review")
    literal = {m[2]: m[3] for m in REF.finditer(text)}
    identity, others = {}, {}
    for ref in refs:
        pkg, version = ref.get("Include"), ref.get("Version")
        simple = ref.attrib == {"Include": pkg, "Version": version} and not len(ref) and literal.get(pkg) == version
        require(pkg and pkg.lower() not in {p.lower() for p in (*identity, *others)}, "Ambiguous direct reference")
        if family(pkg):
            require(simple, "Unrecognized identity package syntax: " + pkg)
            ver(version)
            identity[pkg] = version
        elif simple and VERSION.fullmatch(version):
            others[pkg] = version
    return tfms[0].text, identity, others


def inventory(sha):
    require(SHA.fullmatch(sha), "Invalid base commit")
    tree = paths(git("ls-tree", "-r", "--name-only", "-z", sha))
    consumers = {}
    for path in tree:
        name = PurePosixPath(path).name.lower()
        require(path.startswith("tests/") or name not in ("nuget.config", "packages.lock.json", "packages.config") and
                not name.endswith((".props", ".targets")), "Unreviewed feed/restore/lock input: " + path)
        if name.endswith(".csproj"):
            found = manifest(blob(sha, path).decode("utf-8-sig"))
            if found:
                consumers[path] = dict(zip(("framework", "identity", "others"), found))
    require(consumers, "No MSAL or Microsoft.Identity.Web consumers found")
    tested = set()
    for name in sorted(SCENARIOS):
        test = f"tests/Samples/{name}/{name}.csproj"
        require(test in tree, "Missing functional tests: " + name)
        for ref in ET.fromstring(blob(sha, test)).iter("ProjectReference"):
            tested.add(os.path.normpath(os.path.join(os.path.dirname(test), ref.get("Include"))).replace("\\", "/"))
    require(set(consumers) <= tested, "Consumer without functional tests: " + ", ".join(sorted(set(consumers) - tested)))
    return consumers


# --- Public evidence --------------------------------------------------------------------------

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise Blocked("Evidence endpoint redirected; review upstream identity")


def framework(name):
    name = (name or "").lower().lstrip(".")
    return name if re.fullmatch(r"net\d+\.\d+|netstandard\d\.\d", name) else None


def minimum(spec):
    match = re.match(r"[\[(]?\s*([^,\])\s]+)", spec or "")
    return match[1] if match else None


class Public:
    def __init__(self):
        self.client = urllib.request.build_opener(NoRedirect())

    def get(self, url):
        req = urllib.request.Request(url, headers={"User-Agent": "identity-sample-maintenance/2",
                                                   "Accept-Encoding": "gzip"})
        token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
        if token and url.startswith(API):
            req.add_unredirected_header("Authorization", "Bearer " + token)
        with self.client.open(req, timeout=60) as resp:
            encoding = resp.headers.get("Content-Encoding", "identity").strip().lower()
            require(encoding in ("gzip", "identity"), "Unsupported evidence content encoding")
            data = resp.read(MAX_EVIDENCE_BYTES + 1)
        require(len(data) <= MAX_EVIDENCE_BYTES, "Evidence exceeds size bound")
        if encoding == "gzip":
            try:
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as decoded:
                    data = decoded.read(MAX_EVIDENCE_BYTES + 1)
            except (OSError, EOFError, zlib.error) as ex:
                raise Blocked("Invalid gzip evidence") from ex
            require(len(data) <= MAX_EVIDENCE_BYTES, "Decoded evidence exceeds size bound")
        return data

    def json(self, url):
        return json.loads(self.get(url))

    @lru_cache(maxsize=None)
    def releases(self, pkg):
        """Listed, undeprecated stable versions with their per-framework dependency minimums."""
        base = f"{REG}/{pkg.lower()}/"
        result = {}
        for page in self.json(base + "index.json")["items"]:
            if "items" not in page:
                require(page["@id"].startswith(base), "Unverified NuGet registration page")
                page = self.json(page["@id"])
            for leaf in page["items"]:
                entry = leaf["catalogEntry"]
                require(entry["id"].lower() == pkg.lower() and type(entry["listed"]) is bool,
                        "Unverified NuGet registration")
                version = entry["version"].split("+")[0]
                if not entry["listed"] or entry.get("deprecation") or not VERSION.fullmatch(version):
                    continue
                result[version] = {
                    framework(g.get("targetFramework")): {d["id"]: minimum(d.get("range"))
                                                          for d in g.get("dependencies", [])}
                    for g in entry.get("dependencyGroups", []) if framework(g.get("targetFramework"))}
        require(result, "No listed stable release: " + pkg)
        return result

    @lru_cache(maxsize=None)
    def commit(self, pkg, version):
        ident = pkg.lower()
        root = ET.fromstring(self.get(f"{FEED}/{ident}/{version}/{ident}.nuspec"))
        for elem in root.iter():
            elem.tag = elem.tag.rsplit("}", 1)[-1]
        meta = root.find("./metadata")
        require(meta is not None and meta.findtext("id").lower() == ident and meta.findtext("version") == version,
                "Mismatched package identity")
        repo = meta.find("repository")
        source = f"https://github.com/{FAMILIES[family(pkg)]}".lower()
        require(repo is not None and repo.get("type") == "git" and
                repo.get("url", "").lower().rstrip("/") in (source, source + ".git") and
                SHA.fullmatch(repo.get("commit", "")), "Missing verified package source: " + pkg)
        return repo.get("commit")

    @lru_cache(maxsize=None)
    def evidence(self, pkg, version):
        source, commit = FAMILIES[family(pkg)], self.commit(pkg, version)
        for tag in (version, "v" + version):
            try:
                release = self.json(f"{API}{source}/releases/tags/{tag}")
            except urllib.error.HTTPError as ex:
                if ex.code == 404:
                    continue
                raise
            require(release["tag_name"] == tag and release["draft"] is False and release["prerelease"] is False and
                    release["published_at"] and
                    release["html_url"] == f"https://github.com/{source}/releases/tag/{tag}",
                    "Upstream release not published/stable")
            require(self.json(f"{API}{source}/commits/{tag}")["sha"] == commit,
                    "Package source commit differs from release tag")
            return {"package": pkg, "version": version, "commit": commit, "release": release["html_url"],
                    "nuspec": f"{FEED}/{pkg.lower()}/{version}/{pkg.lower()}.nuspec"}
        raise Blocked(f"Missing upstream release: {pkg} {version}")

    def tip(self, repo, base):
        sha = self.json(f"{API}{repo}/branches/{urllib.parse.quote(base, safe='')}")["commit"]["sha"]
        require(SHA.fullmatch(sha), "Invalid remote branch tip")
        return sha

    def pages(self, url, maximum):
        result = []
        for page in range(1, maximum // 100 + 2):
            batch = self.json(f"{url}{'&' if '?' in url else '?'}per_page=100&page={page}")
            require(isinstance(batch, list) and len(batch) <= 100 and len(result) + len(batch) <= maximum,
                    "PR listing incomplete or exceeds bound")
            result.extend(batch)
            if len(batch) < 100:
                return result
        raise Blocked("Incomplete pagination")

    def overlap(self, repo, base, wanted):
        url = API + repo + "/pulls"
        for pr in self.pages(f"{url}?state=open&base={urllib.parse.quote(base, safe='')}", 1000):
            one = f"{url}/{pr['number']}"
            count = self.json(one)["changed_files"]
            files = self.pages(one + "/files", 3000)
            require(len(files) == count, "Incomplete PR files")
            if any(set(wanted) & {f["filename"], f.get("previous_filename")} for f in files):
                return pr["number"]
        return None


# --- Update selection -------------------------------------------------------------------------

def collect(public, consumers, excluded=()):
    """Offer each project the newest stable family release supporting its actual framework."""
    offers = {}
    for path, item in consumers.items():
        for root in sorted({family(p) for p in item["identity"]}):
            used = {p: v for p, v in item["identity"].items() if family(p) == root}
            common = set.intersection(*(set(public.releases(p)) for p in used))
            floor = max(ver(v) for v in used.values())
            require(common and max(map(ver, common)) >= floor, "Installed version newer than listed stable")
            newest = max(common, key=ver)
            target = next((v for v in sorted(common, key=ver, reverse=True) if ver(v) >= floor and
                           f"{root} {v}" not in excluded and
                           all(item["framework"] in public.releases(p)[v] for p in used)), None)
            offer = {"newest_stable": newest, "target": target}
            rejected = [v for v in common if f"{root} {v}" in excluded]
            notes = [f"{v} adds or worsens a production advisory" for v in rejected]
            if target != newest and newest not in rejected:
                notes.append(f"{newest} has no explicit {item['framework']} support, and frameworks are not changed")
            if notes:
                offer["note"] = "; ".join(notes)
            if target and any(v != target for v in used.values()):
                offer["evidence"] = [public.evidence(p, target) for p in sorted(used)]
                offer["dependencies"] = {p: public.releases(p)[target][item["framework"]] for p in sorted(used)}
            offers.setdefault(path, {})[root] = offer
    return offers


def expected(consumers, offers):
    """Exact edits implied by the offers, including direct dependencies raised to a stated minimum."""
    result = []
    for path, item in sorted(consumers.items()):
        needed = {}
        for pkg, old in item["identity"].items():
            offer = offers[path][family(pkg)]
            if offer["target"] and ver(offer["target"]) > ver(old):
                needed[pkg] = (old, offer["target"])
        names = {p.lower(): p for p in item["others"]}
        for offer in offers[path].values():
            for deps in offer.get("dependencies", {}).values():
                for dep, low in deps.items():
                    pkg = names.get(dep.lower())
                    if pkg and low and ver(low) > ver(needed.get(pkg, (0, item["others"][pkg]))[1]):
                        needed[pkg] = (item["others"][pkg], low)
        result += [{"project": path, "package": p, "old": old, "new": new} for p, (old, new) in sorted(needed.items())]
    return result


def verify_updates(proposal, wanted):
    updates = proposal["updates"]
    require(isinstance(updates, list) and all(set(u) == {"project", "package", "new"} for u in updates),
            'Each update needs exactly "project", "package" and "new"')
    got = sorted((u["project"], u["package"], u["new"]) for u in updates)
    want = sorted((c["project"], c["package"], c["new"]) for c in wanted)
    require(len(got) == len(set(got)), "Duplicate updates")
    wrong, missing = sorted(set(got) - set(want)), sorted(set(want) - set(got))
    require(not wrong, f"Not a verified upgrade: {wrong[:3]}")
    require(not missing, f"Missing outdated references: {missing[:3]}")


# --- Candidate construction -------------------------------------------------------------------

def editable(path, plan):
    roots = {c["project"].rsplit("/", 1)[0] + "/" for c in plan["changes"]}
    return isinstance(path, str) and ".." not in path and SOURCE.fullmatch(path) is not None and \
        any(path.startswith(r) for r in roots) and "/AppCreationScripts/" not in path


def planned(changes, plan):
    require(isinstance(changes, list) and len(changes) <= 15, "Invalid agent plan")
    tree = {line.split("\t", 1)[1] for line in paths(git("ls-tree", "-r", "-z", plan["base_sha"]))
            if line.startswith("100644 blob ")}
    result = set()
    for item in changes:
        path = item["path"]
        require(editable(path, plan) and path in tree and path not in result, f"Not an editable sample source: {path}")
        require(isinstance(item["reason"], str) and 0 < len(item["reason"].strip()) <= 2000, "Missing rationale")
        result.add(path)
    return result


def source_files(record, plan):
    require(record["base_sha"] == plan["base_sha"] and isinstance(record["edits"], list) and
            len(record["edits"]) <= 40, "Invalid agent edits or base")
    allowed = planned(record["plan"], plan)
    files = {}
    for edit in record["edits"]:
        path, before, after = edit["path"], edit["before"], edit["after"]
        require(path in allowed, f"Edit outside the plan: {path}")
        require(isinstance(before, str) and before.strip() and isinstance(after, str) and before != after and
                len(before) + len(after) <= 24000 and "\0" not in after, "Invalid edit")
        text = files.get(path) or blob(plan["base_sha"], path).decode("utf8")
        require(text.count(before) == 1, f"Edit must match one exact source span: {path}")
        files[path] = text.replace(before, after)
    require(set(files) == allowed, "Every planned file needs an edit")
    for path, text in files.items():
        base = blob(plan["base_sha"], path).decode("utf8")
        require(text != base, "Edit has no effect: " + path)
        for token in set(WEAKENING.findall(text)):
            require(text.count(token) <= base.count(token), f"Edit may weaken security ({token}): {path}")
        for token in set(KEEP.findall(base)):
            require(text.count(token) >= base.count(token), f"Edit removes a security check ({token}): {path}")
    return {p: t.encode("utf8") for p, t in files.items()}


def candidate_files(plan, record=None):
    require(plan["status"] == "ready" and plan["changes"], "Plan is not ready")
    consumers = inventory(plan["base_sha"])
    require(plan["changes"] == expected(consumers, plan["offers"]), "Plan differs from base inventory and evidence")
    files = {}
    for path in {c["project"] for c in plan["changes"]}:
        new = {c["package"]: c["new"] for c in plan["changes"] if c["project"] == path}
        text = blob(plan["base_sha"], path).decode("utf8")
        files[path] = REF.sub(lambda m: m[1] + new.get(m[2], m[3]) + m[4], text).encode("utf8")
        after = manifest(files[path].decode("utf-8-sig"))
        require(all({**after[1], **after[2]}[p] == v for p, v in new.items()), "Package update was not applied")
    if record:
        files.update(source_files(record, plan))
    return files


def validate(plan, record=None):
    """Require the checkout to differ from base by exactly the candidate bytes; return its tree ID."""
    files = candidate_files(plan, record)
    require(git("rev-parse", "HEAD").decode().strip() == plan["base_sha"], "Candidate base mismatch")
    require(not git("ls-files", "--others", "--exclude-standard", "-z"), "Unexpected untracked files")
    raw = paths(git("diff", "--no-renames", "--raw", "-z", "HEAD"))
    require(set(raw[1::2]) == set(files), "Unexpected candidate diff paths")
    require(all(re.fullmatch(r":100644 100644 [0-9a-f]+ [0-9a-f]+ M", item) for item in raw[::2]),
            "Unexpected file mode or change type")
    require(all(not Path(p).is_symlink() and Path(p).read_bytes() == data for p, data in files.items()),
            "Candidate content changed")
    git("-c", "core.autocrlf=false", "add", "--", *sorted(files))
    return git("write-tree").decode().strip()


def apply(plan, record=None):
    files = candidate_files(plan, record)
    require(git("rev-parse", "HEAD").decode().strip() == plan["base_sha"] and not git("status", "--porcelain", "-z"),
            "Apply requires a clean checkout of the base")
    for path, data in files.items():
        require(Path(path).read_bytes() == blob(plan["base_sha"], path), "Checkout must use core.autocrlf=false")
        Path(path).write_bytes(data)
    return validate(plan, record)


# --- Production advisories --------------------------------------------------------------------

def findings(report, projects, root):
    """Flatten `dotnet list package --vulnerable` JSON; reject incomplete evidence."""
    require(report.get("version") == 1 and not report.get("problems") and
            any(s.startswith("https://api.nuget.org/") for s in report.get("sources", [])), "Incomplete advisory evidence")
    result, seen = {}, set()
    for project in report["projects"]:
        path = os.path.relpath(project["path"], root).replace("\\", "/")
        seen.add(path)
        for target in project.get("frameworks", []):
            for package in target.get("topLevelPackages", []) + target.get("transitivePackages", []):
                for issue in package.get("vulnerabilities", []):
                    key = f"{path} | {package['id']} | {issue['advisoryurl']}"
                    result[key] = max(result.get(key, 0), SEVERITY[issue["severity"].lower()])
    require(seen == projects, "Advisory report does not cover the requested projects")
    return result


def worsened(base, candidate):
    return sorted(key for key, level in candidate.items() if level > base.get(key, 0))


def audit(plan, record=None):
    """Compare production advisories for every consumer against the exact base, in throwaway worktrees."""
    env = {k: v for k, v in os.environ.items() if not re.search(r"TOKEN|SECRET|PRIVATE_KEY|^ACTIONS_", k)}
    projects, results = sorted(inventory(plan["base_sha"])), []
    for files in ({}, candidate_files(plan, record)):
        holder = Path(tempfile.mkdtemp(prefix="audit-")).resolve()
        root = holder / "tree"
        git("worktree", "add", "--detach", str(root), plan["base_sha"])
        try:
            for path, data in files.items():
                (root / path).write_bytes(data)
            (root / "global.json").write_text(json.dumps({"sdk": {"version": AUDIT_SDK, "rollForward": "disable"}}))
            total = {}
            for path in projects:
                def dotnet(*args):
                    p = subprocess.run(["dotnet", *args], cwd=root, env=env, text=True, encoding="utf8",
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
                    require(p.returncode == 0, f"dotnet {args[0]} failed for {path}:\n{p.stdout[-3000:]}")
                    return p.stdout
                dotnet("restore", path)
                out = dotnet("list", path, "package", "--vulnerable", "--include-transitive", "--format", "json")
                total.update(findings(json.loads(out[out.index("{"):]), {path}, root))
            results.append(total)
        finally:
            git("worktree", "remove", "--force", str(root))
            shutil.rmtree(holder, ignore_errors=True)
    base, candidate = results
    return {"base": len(base), "candidate": len(candidate), "fixed": len(set(base) - set(candidate)),
            "new_or_worsened": worsened(base, candidate)}


# --- Publication ------------------------------------------------------------------------------

def recheck(plan, files, public):
    """Return an overlapping PR number, or None when the plan is still exactly current."""
    consumers = inventory(plan["base_sha"])
    require(collect(public, consumers, plan["excluded"]) == plan["offers"], "Release evidence changed since planning")
    duplicate = public.overlap(plan["repo"], plan["base"], files)
    require(public.tip(plan["repo"], plan["base"]) == plan["base_sha"], "Base branch moved")
    return duplicate


def check_results(directory, tree):
    reports = [json.loads(p.read_text("utf-8-sig")) for p in sorted(directory.glob("**/*.json"))]
    require(sorted(r["scenario"] for r in reports) == sorted({"Repository", *SCENARIOS}), "Missing validation results")
    require(all(r["status"] == "PASS" and r["tree"] == tree for r in reports),
            "Validation failed or covers a different candidate")
    return reports


def pr_body(plan, record, reports):
    def plain(text):
        return re.sub(r"[`<>@\[\]|#*_]|\s+", " ", text).strip()[:600]
    changes = "\n".join(f"* `{c['project']}`: {c['package']} {c['old']} -> {c['new']}" for c in plan["changes"])
    fixes = "\n".join(f"* `{p['path']}`: {plain(p['reason'])}" for p in record["plan"]) or \
        "* None needed: the dependency-only candidate passed every build and test."
    evidence = {e["nuspec"]: e for by in plan["offers"].values() for o in by.values() for e in o.get("evidence", [])}
    sources = "\n".join(f"* [{e['package']} {e['version']}]({e['release']}), source commit `{e['commit']}`"
                        for _, e in sorted(evidence.items()))
    notes = "\n".join(sorted({f"* {root}: {o['note']}." for by in plan["offers"].values()
                              for root, o in by.items() if "note" in o}))
    audit_result = next(r["audit"] for r in reports if r["scenario"] == "Repository")
    tests = "\n".join(f"pwsh tests/Samples/run.ps1 -Scenario {r['scenario']} -Out report.json  # passed"
                      for r in reports if r["scenario"] in SCENARIOS)
    run = f"{os.environ['GITHUB_SERVER_URL']}/{plan['repo']}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    body = Path(".github/PULL_REQUEST_TEMPLATE.md").read_text(encoding="utf8")
    for old, new in (
            ("* ...", f"Update the MSAL / Microsoft.Identity.Web packages this repository already uses.\n\n{changes}\n\n"
                      f"Source changes inferred by the AI planner and written by the AI implementer:\n{fixes}"),
            ("[ ] Other... Please describe:", "[x] Other... Please describe: dependency maintenance"),
            ("git clone [repo-address]\ncd [repo-name]\ngit checkout [branch-name]\nnpm install",
             f"gh pr checkout <this PR> --repo {plan['repo']}"),
            ("manually test -->\n```\n```",
             f"manually test -->\n```\ndotnet build buildAllSlns.proj  # passed\n{tests}\n```"),
            ("* ...", "* Package versions, source changes, whether the change is breaking for sample users, and "
                      "sign-in behavior. Live Entra sign-in was not run."),
            ("any other helpful information that may be needed here. -->",
             f"any other helpful information that may be needed here. -->\n{sources}\n{notes}\n"
             f"* Production advisories: {audit_result['base']} at base, {audit_result['candidate']} after; "
             f"{audit_result['fixed']} fixed, 0 new or worsened.\n"
             f"* Base `{plan['base_sha']}`. [Plan, diagnostics and results]({run}).\n"
             "* Generated by the maintenance workflow. Human review is required; it never merges.")):
        require(old in body, "PR template changed; update the generated body")
        body = body.replace(old, new, 1)
    return body


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("apply", "validate", "audit", "stamp", "publishable"))
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--edits", type=Path, help="agent edits; omit for the dependency-only candidate")
    parser.add_argument("--report", type=Path, help="result to write or stamp")
    parser.add_argument("--results", type=Path, help="directory of stamped results")
    parser.add_argument("--body", type=Path, help="PR body to write")
    args = parser.parse_args(argv)
    try:
        plan = json.loads(args.plan.read_text("utf8"))
        record = json.loads(args.edits.read_text("utf8")) if args.edits else None
        if args.action == "apply":
            print(apply(plan, record))
        elif args.action == "validate":
            print(validate(plan, record))
        elif args.action == "audit":
            result = audit(plan, record)
            print(json.dumps(result, indent=2))
            require(not result["new_or_worsened"], "New or worsened production advisories")
            args.report.write_text(json.dumps({"scenario": "Repository", "status": "PASS", "audit": result}), "utf8")
        elif args.action == "stamp":
            # Bind a result to the candidate bytes still present after its builds and tests.
            report = json.loads(args.report.read_text("utf-8-sig"))
            args.report.write_text(json.dumps({**report, "tree": validate(plan, record)}, indent=2), "utf8")
        else:
            tree = apply(plan, record)
            reports = check_results(args.results, tree)
            duplicate = recheck(plan, candidate_files(plan, record), Public())
            args.body.write_text(pr_body(plan, record, reports), "utf8")
            print(f"skip: PR {duplicate} overlaps" if duplicate else "publish")
        return 0
    except (ValueError, KeyError, TypeError, AttributeError, OSError, ET.ParseError) as ex:
        print(f"::error::blocked: {ex}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
