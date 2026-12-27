# BlackFortress in Admetos

This directory holds what BlackFortress needs to join the Admetos ecosystem. Admetos is one account, one event bus and one MCP address shared by a set of products, each with one job. Nothing here changes how BlackFortress runs on its own: the scanner, the `bf` command, the GitHub Action and the stdio MCP server work without Admetos.

| File | What it is |
|---|---|
| `admetos-app.json` | The app manifest, served at `/.well-known/admetos-app.json` once BlackFortress is hosted. |
| `schemas/events/*.json` | JSON Schemas (2020-12) for the data of the four events the manifest publishes. |
| `products-entry.json` | The `content/products.json` entry for the admetos.org site. |
| `site.patch` | A `git apply` diff for the Admetos repository: the product entry, cross-links with Symbolic, the site-kit brand, the product map row and the regenerated pages. |

The manifest is checked by `test/integrations/admetos.test.ts`, which restates the manifest rules from the Admetos spec (id pattern, reserved ids, the closed scope vocabulary, the event namespace, tool and object declarations) without importing Admetos code.

## One job

Admetos gives each product one job a stranger can name in a sentence, and nothing is built in one product that another owns.

- **BlackFortress answers one question: is this software safe to ship?** It finds vulnerable dependencies, exposed secrets, risky code and configuration, and license conflicts, proposes fixes, and proves each fix with a re-scan. Its records are findings (`finding`, a `work` item) and scans (`scan`, a `run`).
- **Symbolic owns the release gate.** BlackFortress does not run a second gate. Symbolic reads the BlackFortress scan result (the verdict, coverage, `resultSha256`) as one input to its own gate, the same way it reads test evidence. A `scan.completed` event with verdict `fail` or `hold` is what a Symbolic gate criterion checks; `hold` means coverage was incomplete, so a clean result proves nothing.
- **Operate receives findings as work.** An open finding is a `work` item with an owner, so it shows up in Operate's inbox next to every other thing that needs a person. BlackFortress keeps the finding's detail; Operate keeps the assignment and the conversation about it.
- **Govern decides what agents may do.** BlackFortress declares what each MCP tool does (below); the gateway and Govern apply the policy. BlackFortress does not keep its own agent permissions.

Compliance programs (control mapping for SOC 2 or ISO 27001) are a different job and are not part of BlackFortress.

## The manifest

`admetos-app.json` uses the placeholder host `blackfortress.invalid` for every BlackFortress URL. `.invalid` is reserved (RFC 2606) and never resolves, so the file cannot point anyone at a domain nobody owns. The manifest schema requires https URLs, so `null` is not accepted there; the site entry and the site-kit brand use `null` for the unknown domain instead. When the hosted service has a domain, replace `blackfortress.invalid` in the manifest and in the `$id` of each event schema, then register it.

Scopes: `openid profile email org:read events:publish events:subscribe connections:use`. GitHub is reached through the workspace's connection (`connections:use`), not a separate GitHub App. Agent tokens may carry `org:read connections:use`.

Events published (all ids, hashes, enums and counts; never a title, snippet, advisory text, secret value or person):

| Type | When |
|---|---|
| `com.admetos.blackfortress.scan.completed` | A scan of one repository at one commit finished. Carries the verdict, coverage and counts by severity. |
| `com.admetos.blackfortress.finding.opened` | A finding is active that was not active in the previous scan. |
| `com.admetos.blackfortress.finding.resolved` | The lockfile has the package in a version that is not reported (`fixed`), a full-coverage scan no longer shows it, which is no proof of a repair (`no-longer-reported`), or a person accepted the risk with an expiry (`accepted`). A partial scan never resolves a finding. |
| `com.admetos.blackfortress.fix.proposed` | A fix pull request is open and a re-scan of its branch no longer shows the finding. |

Events received: `com.admetos.connections.github.push`, `com.admetos.connections.github_pull_request.changed` and `com.admetos.connections.github_workflow_run.completed`.

MCP tools, as the gateway federates them (`blackfortress_<tool>`):

| Tool | Effect | Notes |
|---|---|---|
| `scan_repository` | write | Records a scan and its findings. Output untrusted (advisory text and file paths come from outside the workspace). |
| `list_findings` | read | Output untrusted. |
| `get_finding` | read | Target `finding`. Output untrusted. |
| `plan_fix` | read | Target `finding`. Returns a plan and stores nothing. |
| `verify_fix` | write | Target `finding`. Records verification evidence. |
| `accept_risk` | write | Target `finding`. Taken back by `remove_risk_acceptance`. Needs a reason and an expiry. |
| `remove_risk_acceptance` | write | Target `finding`. Taken back by a person, since re-accepting needs a person's reason. |
| `open_fix_pull_request` | external | Target `finding`. Leaves the workspace; taken back by a person closing the pull request. |

No tool acts on a deployed runtime, so none declares `environment`. If a tool is added that does (for example one that checks a production deployment), it must declare it.

These declarations are a contract for the hosted MCP server. `remove_risk_acceptance` is declared here so that `accept_risk` has an inverse; the MCP server must expose it, or the compensation for `accept_risk` should become `manual`. If `plan_fix` ever starts storing plans, its effect must become `write`.

`open_fix_pull_request` is the hosted form of `bf fix --open-pr`: one call for one finding, a draft pull request, never a merge, and never a side effect of a scan or of `plan_fix`. The stdio server that ships today does not have it. It has `prepare_fix`, which makes the same verified branch in a local checkout and cannot push; that tool is not in the manifest because a hosted service has no local checkout to leave a branch in.

## Replacing the per-repository Snyk process

Today each Admetos repository runs Snyk by hand or in a workflow (`platform/docs/runbooks/snyk.md`): a `pnpm snyk` script, a `.snyk` policy with reasoned, expiring ignores, high and critical block, medium and low read weekly. BlackFortress covers the same ground with one tool and no account per repository:

| Snyk step | BlackFortress |
|---|---|
| `snyk test` (dependencies) | `bf scan` dependency scanner, OSV advisories |
| `snyk code test` | `bf scan` code, secret and configuration scanners |
| `.snyk` ignores with reason and expiry | `.blackfortress.json` `ignores`, each with `reason` and `expires` (an expired ignore stops applying and is reported) |
| `.snyk` excludes | `.blackfortress.json` `exclude` |
| High and critical block | `failOn: "high"`, the default |
| Weekly monitor snapshot | A scheduled run of the GitHub Action, or a scan on each `github.push` event once hosted |
| Fix pull requests | `bf fix` makes one local branch per vulnerable npm or pnpm package and proves it with a re-scan. It pushes and opens a draft pull request only when a person or workflow passes `--open-pr`. Nothing opens pull requests on its own, and nothing merges them. Other ecosystems get commands from `bf fix-plan` |

Per repository, once the `bf` command and the GitHub Action are released:

1. Add `.blackfortress.json` with the same excludes as the old `.snyk` (build output, fixtures, tests) and copy over any live ignores with their reason and expiry.
2. Replace the `snyk` and `snyk:monitor` scripts with a `bf scan --fail-on high` script.
3. Replace the Snyk workflow with the BlackFortress Action on pull requests and on a weekly schedule. No token is needed for a scan.
4. Remove `.snyk`, the workflow and the `SNYK_TOKEN` secret once a BlackFortress run has passed on the default branch.

Once BlackFortress is hosted and installed in the workspace, steps 2 and 3 become optional: the app scans on push and pull request events from the GitHub connection.

## Applying the site patch

The patch was made against the Admetos repository at commit `4d665f3`. From the root of an Admetos checkout:

```sh
git apply --check /path/to/blackfortress/integrations/admetos/site.patch
git apply /path/to/blackfortress/integrations/admetos/site.patch
python3 scripts/build-pages.py   # regenerates the same pages; the tree should not change
```

It changes:

- `content/products.json`: adds BlackFortress after Symbolic, with `url` and `source` set to `null` until a domain is confirmed, and `related` links between BlackFortress and Symbolic.
- `scripts/build-pages.py`: a product page shows "Visit" only when `url` is set, and a "See <product>" button for each `related` product.
- `platform/packages/site-kit/ecosystem.json`: a BlackFortress brand with `domain: null`, so sites render it without a link.
- `platform/docs/product-map.md`: a row under "Build software".
- `README.md` and `references/design-provenance.md`: the route count and the product list.
- Generated output: `products/blackfortress/index.html` (new), `products/symbolic/index.html`, `products/index.html`, the company metric count and alias pages, `content/routes.json`, `public/sitemap.xml`.

Not in the patch, and worth doing with it: a `## BlackFortress` section in `platform/docs/product-map.md` and an ADR for the map change, the ownership row in `platform/docs/goal.md`, the `finding` and `scan` kinds in the record ownership table, and a mark under `public/brand/` once one exists.
