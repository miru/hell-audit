# Developer guide

[日本語](development_ja.md)

A guide for people who change hell-audit. How it works inside is in [Architecture](architecture_en.md); the rules to keep and how they were decided are in [docs/ai/DECISIONS.md](ai/DECISIONS.md) (Japanese).

## Rules to keep

With every change, check that none of these is broken. Each of them is also checked in the [self-audit before a release](#release).

1. The collecting side only reads. It changes no configuration, listens on nothing and makes no outbound connections
2. The parts that run as root do not read data fetched from the outside
3. External commands are run only by `crates/core/src/runner.rs`. Data from the server is never put into arguments
4. Failures never look like "no problems". Anything that could not be collected, checked or evaluated becomes a finding
5. A report is treated as possibly written by a compromised server
6. No `unsafe`

## Checking locally

GitHub Actions runs only when started by hand (D27). Everyday checks are done locally.

```bash
tools/self-audit.sh
```

| Check | Details |
| --- | --- |
| Formatting | `cargo fmt --all --check` |
| lint | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| Tests | `cargo test --workspace --locked` |
| Dependencies | Vulnerabilities, licenses, sources ([cargo-deny](https://github.com/EmbarkStudios/cargo-deny) and `deny.toml`) |
| `unsafe` | Not used |
| Command execution | Only in one place, `runner.rs` |
| GitHub Actions | Pinned to commits |
| Secrets | No strings that look like secrets |

### Checking on Linux

Things that only real Linux can show, such as systemd, lynis and SELinux, are run on a disposable Linux. On a local Mac, use a Lima VM.

```mermaid
flowchart TD
  A["Change"] --> B["tools/self-audit.sh<br>(on Mac or Linux)"]
  B --> C{"What changed?"}
  C -- "how a module collects" --> D["tools/test-on-host.sh<br>all modules on<br>an Ubuntu VM"]
  C -- "role, systemd units" --> E["tools/test-role.sh<br>Ubuntu and Rocky 9<br>with SELinux enabled"]
  C -- "sending" --> F["tools/test-delivery.sh<br>from 2 hosts to<br>a real hell-mon"]
  C -- "evaluation, docs only" --> G["self-audit alone<br>is enough"]
```

| What | Command | Needs |
| --- | --- | --- |
| All modules with the real tools (disposable Linux, root) | `HELL_AUDIT_DISPOSABLE=1 tools/test-on-host.sh <executables folder>` | jq, openssl, lynis, sshd, ufw, nftables, nginx, ModSecurity, auditd, ansible-core, curl, Docker |
| Ansible role (disposable Linux, root) | `HELL_AUDIT_DISPOSABLE=1 tools/test-role.sh <executables folder> <where to put reports>` | ansible-core |
| The manual block role (disposable Linux, root) | `HELL_AUDIT_DISPOSABLE=1 tools/test-manual-block.sh [block\|release\|key\|remove]...` | ansible-core, nftables, a running sshd, python3, iproute2 |
| How webscan and portscan count and block (anywhere) | `tools/test-ban.py` (also run by `tools/self-audit.sh`) | python3 |
| The webscan role (disposable Linux, root) | `HELL_AUDIT_DISPOSABLE=1 tools/test-webscan.sh` | ansible-core, nginx, nftables, python3, iproute2, curl |
| The portscan role (disposable Linux, root) | `HELL_AUDIT_DISPOSABLE=1 tools/test-portscan.sh` | ansible-core, nftables, python3, iproute2 |
| Rebooting a server with the roles (Ubuntu with cloud-init) | `tools/test-boot.sh [image]` | docker |
| systemd on the RHEL family in a container | `tools/test-role-in-container.sh <image> <executables folder>` | Docker, jq |
| The daily run and the short-interval run end to end (Linux, sends nothing outside) | `tools/test-flows.sh <hell-audit executable>` | python3, util-linux (`unshare`) |
| Whether reports reach hell-mon from 2 hosts | `HELL_AUDIT_DISPOSABLE=1 tools/test-delivery.sh <static executables folder> <hell-mon repository>` | Docker, ansible-core, jq, tools to build hell-mon |
| Per distribution | `tools/test-in-container.sh <image> <executables folder>` | Docker, jq |
| Any of the above in a VM on a Mac | `tools/in-vm.sh <VM name> '<command above>'` | Lima |

Tests that need `HELL_AUDIT_DISPOSABLE=1` change the server's configuration. Run them only in disposable environments.

How to create the VMs, and what each test needs, is in the "確かめ方" (how to check) section of [docs/ai/STATE.md](ai/STATE.md) (Japanese). The build target on an ARM VM is `aarch64-unknown-linux-musl`.

## Adding a module

Third-party modules (external modules) need only the [module development standard](module-dev_en.md). This section is about modules that ship with hell-audit.

| Add it to | When | Location and registration |
| --- | --- | --- |
| Core | It looks only at features that come with every supported OS. It cannot be turned off, so add with care | `crates/modules/src/<name>.rs`, `.with(...)` in `builtin()` in `lib.rs` |
| Bundled | It looks at open source software or a service | `crates/modules/src/bundled/<name>.rs`, `.bundled(...)` in `register()` in `bundled/mod.rs` |

```mermaid
flowchart TD
  A["Implement Module"] --> B["Choose a layer<br>and register"]
  B --> C["Tests<br>fixed output<br>with FakeRunner"]
  C --> D["test-on-host.sh<br>on real Linux"]
  D --> E["Specification<br>modules_ja.md<br>modules_en.md<br>changelog.md"]
```

1. Create `<name>.rs` in the location above and implement the `Module` trait. The rules and the functions of `HostCtx` are [the same](module-dev_en.md#rules) as for external modules
   - `manifest`: id, version (starting at 1), every command used, supported OS, whether root is needed
   - `detect`: if the tool is missing, `Availability::Missing(reason)`
   - `collect`: use only `run` and `read` of `HostCtx`. Paths to read are constants written in the code
   - `parse`: turn raw output into facts. Keep only what may go into the report (no full logs, no secrets, no strings an attacker can make long)
   - `evaluate`: produce findings from the facts, earlier facts and the policy. Put `#[serde(deny_unknown_fields, default)]` on the policy struct
2. Register it in the function above. Change nothing else. `crates/modules/tests/contract.rs` checks the rules for every registered module
3. Write tests. `FakeRunner` in `hell_audit_core::testing` is a fake server that returns fixed output for given commands. Real output may also be placed in `crates/modules/tests/fixtures/` (remove real addresses and host names)
4. Run `tools/test-on-host.sh` on real Linux, on both Ubuntu and the RHEL family
5. Update the docs: the findings table in the [specification](SPEC_en.md), one line in the [module list](modules_en.md) (Japanese and English versions), one line in `changelog.md`

When the shape of the facts (`facts.data`) changes, raise the module's `version`. Earlier facts with another version are not compared, so findings that "compare with the previous report" are not raised once.

### Adding a correlation

Checks that compare facts from several modules are written with the `Correlation` trait and added to `crates/modules/src/correlate.rs`. They run only on the audit server.

## Updating the docs

| What changed | Docs to update |
| --- | --- |
| Findings, policy keys, report format | [Specification](SPEC_en.md) (Japanese and English) |
| Adding or removing a module | Specification, [module list](modules_en.md) (Japanese and English), the tables in the README. For an external module, only `contrib/<id>/README.md` |
| The `Module` trait, `HostCtx`, `tools`, the checking tools | [Module development standard](module-dev_en.md) (Japanese and English), `contrib/example-service` |
| Commands, Ansible role variables, procedures | [Usage guides](guide/) (Japanese and English) |
| Settings users write (policy, notifications, agent, inventory) | [Sample configuration files](../examples/README.md). Keep defaults commented out |
| The report layout, fields of the AI notes | The [sample](../examples/ai-report/README.md) (rebuild it with `UPDATE_SAMPLES=1 cargo test -p hell-audit sample` and read the diff), the [instruction template](../tools/ai/daily-review.md), the sample report in the READMEs (both languages) |
| Crate layout, flows, trust boundaries | [Architecture](architecture_en.md) (Japanese and English) |
| Anything | One line in `changelog.md` |
| Decisions, current state | [docs/ai/DECISIONS.md](ai/DECISIONS.md), [docs/ai/STATE.md](ai/STATE.md) (Japanese) |

AI agents do not edit the specification directly (D15). They write where to put what text in [docs/ai/SPEC_CHANGES.md](ai/SPEC_CHANGES.md) (Japanese), in Japanese and English, and the text is moved into the specification when a person approves it.

Diagrams are written in Mermaid inside the Markdown. Each diagram says one thing, and above it one sentence says what the diagram shows. Do not write real addresses, host names or user names (use examples such as `web1`).

## Branches

There are two branches. `main` holds what has been released and is never changed directly. Work on a branch cut from `develop` and open a pull request against `develop`. At release time, `develop` is merged into `main`. Only released versions from `main` are installed on servers.

Development happens in this public repository too, so anyone can read `develop` and the pull requests against it. Before pushing, check that no values that must stay private (names or addresses of real servers, personal details) are in the files, the commit messages and authors, or the text of the pull request. What has been pushed may remain even if it is deleted later.

A fix for a vulnerability reveals the weakness once it is on `develop`. Prepare it in a private draft security advisory and add it to `develop` just before the release. Do not write about unfixed weaknesses in public issues, pull requests or documents.

## Release

Prepare the version and the record on `develop`, merge into `main`, then tag and publish.

```mermaid
flowchart TD
  A["On develop, raise the<br>version in Cargo.toml<br>write changelog.md"] --> B["Create docs/audits/vX.Y.Z.md<br>from TEMPLATE.md<br>review the code and record it"]
  B --> C["tools/self-audit.sh<br>--release vX.Y.Z"]
  C -- fail --> B
  C -- pass --> D["Merge develop into main<br>with a merge commit"]
  D --> E["On main, pass<br>self-audit.sh --release<br>again, then signed tag"]
  E --> F["Push main and the tag<br>create the GitHub release"]
```

Merge `develop` into `main` with a merge commit. With a squash or rebase merge, the reviewed commit named in the self-audit record is not in the history of `main`, and `--release` fails.

`tools/self-audit.sh --release vX.Y.Z` fails if there is no self-audit record, if any item is unfinished, or if anything other than `docs/` and `changelog.md` changed after the review. If any of these is missing, there is no release. The items checked are in [docs/audits/TEMPLATE.md](audits/TEMPLATE.md).

## Commits and PRs

- Sign commits
- Do not put links to where the AI worked (sessions or projects) in commits or pull requests (D89)
- Do not stack PRs; open every PR against `develop`. The only PR against `main` is the one from `develop` at release time
- Under D30, update the README in both Japanese (`README_ja.md`) and English (`README.md`)
