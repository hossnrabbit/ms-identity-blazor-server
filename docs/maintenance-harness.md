# MSAL and Microsoft.Identity.Web maintenance

[maintenance-update.yml](../.github/workflows/maintenance-update.yml) runs every Monday and on demand. It updates
the MSAL (`Microsoft.Identity.Client*`) and Microsoft.Identity.Web (`Microsoft.Identity.Web*`) packages this
repository already uses, fixes compatibility breaks, and opens one pull request for human review. It never adds an
unused library, changes a target framework or merges.

## How a run works

1. **Discover.** [harness.py](../tools/maintenance/harness.py) reads every tracked project and lists the stable NuGet
   releases each one can use. A release must be listed, not deprecated, explicitly support the project's target
   framework, and trace through its package commit to a published GitHub release.
2. **Plan.** An AI dependency planner proposes the updates, which must match the verified releases exactly. The run
   stops here if everything is current or an open PR touches the same projects. If the upgrade adds or worsens a
   production advisory, one earlier stable upgrade is tried.
3. **Test, then infer.** [maintenance-repair.yml](../.github/workflows/maintenance-repair.yml) tests the
   dependency-only change. If a sample fails to build or pass its tests, an AI planner gets the real failures and the
   SDK source at both versions, and a separate AI implementer writes minimal edits. One repair attempt is allowed.
4. **Validate.** Fresh jobs run all six [sample tests](../tests/Samples/README.md), build every solution and compare
   production advisories with the exact base. Each result is bound to the candidate's Git tree ID.
5. **Publish.** A separate job rebuilds that tree without running it, rechecks the evidence, base and open PRs, then
   pushes a branch and opens the PR as the GitHub App.

Dispatching a branch other than `main` rehearses steps 1 to 4 and never publishes.

## Boundaries

- Agents run as Copilot CLI with read-only file tools on copied evidence and return JSON. The harness rejects edits
  outside the updated projects' `.cs`, `.razor` and `.cshtml` files, and edits that remove or weaken common security checks.
  Those text checks are a backstop, so reviewers must still read any source change.
- Jobs that build or test candidate code have no publishing credential. Only the `publish` job can read the App key.
- The run stops for review if it finds a lockfile, custom feed, shared package version file, conditional restore, or
  an identity consumer without a sample test. Add support for these before committing one.
- The samples target .NET 6 and 7, which are out of support. Newer SDK majors that drop those frameworks are reported
  in the PR but not adopted. Moving the samples to a supported framework is a separate decision.
- Tests use local identity fixtures. They do not perform a live Microsoft Entra sign-in.

## Repository setup

1. Allow Copilot CLI requests from GitHub Actions. The agents use the job token with `copilot-requests: write`.
2. Install the maintenance GitHub App on this repository with contents and pull requests write access.
3. Create the environment `maintenance-publisher`, restricted to `main`, with the secret `MAINTENANCE_APP_PRIVATE_KEY`
   and the variable `MAINTENANCE_APP_CLIENT_ID`. A fork also sets `FORK_MAINTENANCE_APP_SLUG` to its own App.

## Run the checks locally

```powershell
python -m unittest discover -s tools/maintenance
pwsh tests/Samples/run.ps1 -Scenario MyOrg -Out report.json
dotnet build buildAllSlns.proj
```
