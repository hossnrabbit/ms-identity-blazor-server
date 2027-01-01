# Offline sample tests

Each project builds one scenario's own samples. They are separate so that different Microsoft.Identity.Web versions and identically named assemblies are not unified. On Windows with PowerShell 7, Edge, and .NET SDKs 6.0.428 (SQL) and 7.0.410 (everything else):

```powershell
foreach ($scenario in 'MyOrg','Graph','Todo','B2C','B2CTodo','Sql') {
    ./tests/Samples/run.ps1 -Scenario $scenario -Out "$env:TEMP/$scenario.json"
    if ($LASTEXITCODE) { throw "$scenario failed" }
}
```

| Project | What it proves |
|---|---|
| MyOrg, B2C | Edge connects to the sample's Blazor hub. The claims table shows a claim issued **only** on the hub connection, and the menu responds to a circuit click. |
| Graph | `/profile` uses the registered Graph client, requests a delegated `User.Read` header, calls the fixture's `/v1.0/me`, and displays the returned profile. |
| Todo | An authorized write seeds the API's in-memory store. `/todolist` renders the item fetched through the registered delegated downstream client. |
| B2CTodo | The API rejects anonymous access, and the B2C client renders the fixture user's landing page. |
| Sql | The connection factory selects the configured database and assigns the delegated access token. The connection is never opened. |

All hosts bind to loopback and use test-only identities and tokens. No tenant, database or real sign-in is involved. The report lists compiler errors and test failures; the [updater](../../docs/maintenance-harness.md) gives it to the AI repair planner.
