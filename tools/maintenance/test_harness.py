import json
import os
import shutil
import stat
import subprocess
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock, patch

import harness as h

WEB, GRAPH = "Microsoft.Identity.Web", "Microsoft.Identity.Web.MicrosoftGraph"
PROJECT, CODE = "WebApp-sample/Client/sample.csproj", "WebApp-sample/Client/Startup.cs"
SHA = "a" * 40
XML = """<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup><TargetFramework>net7.0</TargetFramework></PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.Identity.Web" Version="2.6.1" />
    <PackageReference Include="Microsoft.Identity.Web.MicrosoftGraph" Version="2.6.1" />
    <PackageReference Include="Microsoft.Data.SqlClient" Version="4.0.0" />
  </ItemGroup>
</Project>
"""
SOURCE = "app.UseAuthentication();\napp.OldCall();\n"


def consumer(framework="net7.0", version="2.6.1"):
    return {PROJECT: {"framework": framework, "identity": {WEB: version, GRAPH: version},
                      "others": {"Microsoft.Data.SqlClient": "4.0.0"}}}


def feed():
    """4.0.0 drops net7.0, 3.10.0 needs a newer SqlClient, and only one package published 3.11.0."""
    source = Mock()
    versions = {"2.6.1": {"net7.0": {}}, "3.9.9": {"net7.0": {}},
                "3.10.0": {"net7.0": {"microsoft.data.sqlclient": "4.0.5"}}, "4.0.0": {"net8.0": {}}}
    source.releases.side_effect = lambda pkg: {**versions, **({"3.11.0": {"net7.0": {}}} if pkg == WEB else {})}
    source.evidence.side_effect = lambda pkg, v: {
        "package": pkg, "version": v, "commit": SHA, "release": "https://example.invalid/" + v, "nuspec": pkg + v}
    return source


class SelectionTests(unittest.TestCase):
    def test_newest_common_release_for_the_framework_with_required_dependencies(self):
        offers = h.collect(feed(), consumer())
        offer = offers[PROJECT][WEB]
        self.assertEqual((offer["target"], offer["newest_stable"]), ("3.10.0", "4.0.0"))
        self.assertIn("no explicit net7.0 support", offer["note"])
        self.assertEqual([(c["package"], c["new"]) for c in h.expected(consumer(), offers)],
                         [("Microsoft.Data.SqlClient", "4.0.5"), (WEB, "3.10.0"), (GRAPH, "3.10.0")])

    def test_advisory_rejection_falls_back_without_downgrading(self):
        self.assertEqual(h.collect(feed(), consumer(), [WEB + " 3.10.0"])[PROJECT][WEB]["target"], "3.9.9")
        offers = h.collect(feed(), consumer(version="3.10.0"), [WEB + " 3.10.0"])
        self.assertIsNone(offers[PROJECT][WEB]["target"])
        self.assertEqual(h.expected(consumer(version="3.10.0"), offers), [])

    def test_current_repository_needs_no_change(self):
        offers = h.collect(feed(), consumer(framework="net8.0", version="4.0.0"))
        self.assertEqual(h.expected(consumer(framework="net8.0", version="4.0.0"), offers), [])

    def test_ai_proposal_must_match_verified_updates(self):
        wanted = [{"project": PROJECT, "package": WEB, "old": "2.6.1", "new": "3.10.0"}]
        good = {"project": PROJECT, "package": WEB, "new": "3.10.0"}
        h.verify_updates({"updates": [good]}, wanted)
        for updates in ([], [good, good], [dict(good, new="9.9.9")], [good, dict(good, package="Left.Pad")]):
            with self.subTest(updates=updates), self.assertRaises(h.Blocked):
                h.verify_updates({"updates": updates}, wanted)


class PublicTests(unittest.TestCase):
    def test_releases_ignore_unlisted_deprecated_and_prerelease(self):
        def leaf(version, **extra):
            return {"catalogEntry": {"id": WEB, "version": version, "listed": True, "dependencyGroups": [
                {"targetFramework": ".NETFramework4.7.2"},
                {"targetFramework": "net7.0", "dependencies": [{"id": "A", "range": "[1.2.3, )"}]}], **extra}}
        source = h.Public()
        source.json = Mock(return_value={"items": [{"items": [
            leaf("3.0.0"), leaf("3.1.0", listed=False), leaf("3.2.0", deprecation={}), leaf("3.3.0-preview"),
            leaf("3.4.0", deprecation={"reasons": ["Legacy"]})]}]})
        self.assertEqual(source.releases(WEB), {"3.0.0": {"net7.0": {"A": "1.2.3"}},
                                                "3.2.0": {"net7.0": {"A": "1.2.3"}}})

    def test_release_tag_must_match_package_commit(self):
        source = h.Public()
        source.commit = Mock(return_value=SHA)
        url = f"https://github.com/{h.FAMILIES[WEB]}/releases/tag/3.0.0"
        release = {"tag_name": "3.0.0", "draft": False, "prerelease": False, "published_at": "2024", "html_url": url}
        for changes, commit, ok in (({}, SHA, True), ({}, "b" * 40, False), ({"prerelease": True}, SHA, False)):
            source.json = Mock(side_effect=[{**release, **changes}, {"sha": commit}])
            source.evidence.cache_clear()
            if ok:
                self.assertEqual(source.evidence(WEB, "3.0.0")["release"], url)
            else:
                with self.assertRaises(h.Blocked):
                    source.evidence(WEB, "3.0.0")

    def test_overlap_reads_renames_on_later_pages_and_requires_completeness(self):
        source = h.Public()
        first = [{"filename": f"other/{n}"} for n in range(100)]
        for last, result in (([{"filename": "new", "previous_filename": PROJECT}], 12), ([{"filename": "x"}], None)):
            source.json = Mock(side_effect=[[{"number": 12}], {"changed_files": 101}, first, last])
            self.assertEqual(source.overlap("o/r", "main", {PROJECT}), result)
        source.json = Mock(side_effect=[[{"number": 12}], {"changed_files": 101}, first, []])
        with self.assertRaisesRegex(h.Blocked, "Incomplete PR files"):
            source.overlap("o/r", "main", {PROJECT})


class AdvisoryTests(unittest.TestCase):
    def report(self, **changes):
        issue = {"severity": "High", "advisoryurl": "https://example.invalid/1"}
        return {"version": 1, "sources": ["https://api.nuget.org/v3/index.json"], "projects": [
            {"path": os.path.join(os.getcwd(), "a.csproj"), "frameworks": [
                {"framework": "net7.0", "transitivePackages": [{"id": "X", "vulnerabilities": [issue]}]}]}], **changes}

    def test_new_and_worsened_findings_block_but_existing_do_not(self):
        key = "a.csproj | X | https://example.invalid/1"
        found = h.findings(self.report(), {"a.csproj"}, os.getcwd())
        self.assertEqual(found, {key: 3})
        self.assertEqual(h.worsened({key: 3}, found), [])
        self.assertEqual(h.worsened({key: 2}, found), [key])
        self.assertEqual(h.worsened({}, found), [key])

    def test_incomplete_report_blocks(self):
        for report, projects in ((self.report(problems=[{"text": "feed down"}]), {"a.csproj"}),
                                 (self.report(sources=[]), {"a.csproj"}), (self.report(), {"a.csproj", "b.csproj"})):
            with self.subTest(report=report), self.assertRaises(h.Blocked):
                h.findings(report, projects, os.getcwd())


class CandidateTests(unittest.TestCase):
    def setUp(self):
        original = Path.cwd()
        root = original / (".harness-test-" + uuid.uuid4().hex)
        root.mkdir()

        def unlock(func, path, _):
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
            func(path)
        self.addCleanup(shutil.rmtree, root, onerror=unlock)
        self.addCleanup(os.chdir, original)
        os.chdir(root)
        for path, text in {PROJECT: XML, CODE: SOURCE, "tests/Samples/One/One.csproj":
                           f'<Project><ItemGroup><ProjectReference Include="../../../{PROJECT}" /></ItemGroup></Project>',
                           "tests/Samples/One/Test.cs": "app.OldCall();\n"}.items():
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_bytes(text.encode())
        p = patch.object(h, "SCENARIOS", {"One"})
        p.start()
        self.addCleanup(p.stop)
        self.git("init", "-q")
        self.git("config", "core.autocrlf", "false")
        self.sha = self.commit()
        offers = h.collect(feed(), h.inventory(self.sha))
        self.plan = {"status": "ready", "repo": "o/r", "base": "main", "base_sha": self.sha, "offers": offers,
                     "excluded": [], "changes": h.expected(h.inventory(self.sha), offers)}

    def git(self, *args):
        return subprocess.check_output(["git", *args], text=True).strip()

    def commit(self):
        self.git("add", ".")
        self.git("-c", "user.name=T", "-c", "user.email=t@example.invalid", "-c", "commit.gpgSign=false",
                 "-c", "core.hooksPath=.none", "commit", "-qm", "Fixture")
        return self.git("rev-parse", "HEAD")

    def record(self, after="app.NewCall();", path=CODE, before="app.OldCall();"):
        return {"base_sha": self.sha, "plan": [{"path": path, "reason": "API changed"}],
                "edits": [{"path": path, "before": before, "after": after}]}

    def test_exact_candidate_is_applied_and_bound_to_its_tree(self):
        tree = h.apply(self.plan, self.record())
        self.assertEqual(Path(PROJECT).read_bytes().decode(),
                         XML.replace("2.6.1", "3.10.0").replace("4.0.0", "4.0.5"))
        self.assertIn("NewCall", Path(CODE).read_text())
        self.assertEqual(h.validate(self.plan, self.record()), tree)
        with self.assertRaises(h.Blocked):
            h.validate(self.plan)
        Path("extra.txt").write_text("x")
        with self.assertRaisesRegex(h.Blocked, "untracked"):
            h.validate(self.plan, self.record())
        Path("extra.txt").unlink()
        Path(CODE).write_text("tampered")
        with self.assertRaisesRegex(h.Blocked, "content changed"):
            h.validate(self.plan, self.record())

    def test_plan_cannot_differ_from_evidence(self):
        self.plan["changes"][0]["new"] = "9.9.9"
        with self.assertRaisesRegex(h.Blocked, "differs from base inventory"):
            h.apply(self.plan)

    def test_edits_stay_in_sample_source_and_keep_security_checks(self):
        cases = {
            "test file": self.record(path="tests/Samples/One/Test.cs"),
            "project file": self.record(path=PROJECT, before="net7.0", after="net8.0"),
            "traversal": self.record(path="WebApp-sample/Client/../Client/Startup.cs"),
            "ambiguous span": self.record(before="app."),
            "removes check": self.record(before="app.UseAuthentication();", after=""),
            "weakens validation": self.record(after="o.ValidateIssuer = false;"),
            "stale base": dict(self.record(), base_sha=SHA),
            "unplanned file": dict(self.record(), plan=[]),
        }
        for name, record in cases.items():
            with self.subTest(name), self.assertRaises(h.Blocked):
                h.candidate_files(self.plan, record)

    def test_unreviewed_restore_input_or_untested_consumer_blocks(self):
        for path, text, reason in (("WebApp-sample/packages.lock.json", "{}", "restore/lock"),
                                   ("WebApp-sample/Other/other.csproj", XML, "without functional tests")):
            file = Path(path)
            file.parent.mkdir(exist_ok=True)
            file.write_text(text)
            with self.subTest(path), self.assertRaisesRegex(h.Blocked, reason):
                h.inventory(self.commit())
            file.unlink()

    def test_results_must_cover_every_scenario_for_the_same_tree(self):
        out = Path("results")
        out.mkdir()
        good = {"status": "PASS", "tree": "t"}
        for reports, ok in (([("One", good), ("Repository", good)], True), ([("One", good)], False),
                            ([("One", dict(good, tree="u")), ("Repository", good)], False),
                            ([("One", dict(good, status="FAIL")), ("Repository", good)], False)):
            for old in out.iterdir():
                old.unlink()
            for name, value in reports:
                (out / (name + ".json")).write_text(json.dumps({"scenario": name, **value}))
            if ok:
                self.assertEqual(len(h.check_results(out, "t")), 2)
            else:
                with self.assertRaises(h.Blocked):
                    h.check_results(out, "t")

    def test_pr_body_fills_the_repository_template_and_neutralizes_agent_text(self):
        template = Path(h.__file__).parents[2] / ".github" / "PULL_REQUEST_TEMPLATE.md"
        Path(".github").mkdir()
        shutil.copy(template, ".github")
        record = self.record()
        record["plan"][0]["reason"] = "See @someone <!-- [x](y)"
        reports = [{"scenario": "One"}, {"scenario": "Repository", "audit": {"base": 3, "candidate": 1, "fixed": 2}}]
        # Not patch.dict: on Windows it drops empty variables when restoring.
        for name, value in (("GITHUB_SERVER_URL", "https://github.com"), ("GITHUB_RUN_ID", "1")):
            if name not in os.environ:
                self.addCleanup(os.environ.pop, name)
                os.environ[name] = value
        body = h.pr_body(self.plan, record, reports)
        self.assertIn(f"{WEB} 2.6.1 -> 3.10.0", body)
        self.assertNotIn("@someone", body)
        self.assertNotIn("npm install", body)
        self.assertIn("## Does this introduce a breaking change?", body)


if __name__ == "__main__":
    unittest.main()
