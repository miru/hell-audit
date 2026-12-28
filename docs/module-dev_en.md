# Module development standard

[日本語](module-dev_ja.md)

The rules for building a module made by a third party (an **external module**) into hell-audit. Modules are expected to be written by AI at a person's request, so this document and the sample [contrib/example-service](../contrib/example-service) are meant to be enough to write a correct one.

- If you are asking for a module, read [How to ask an AI](#how-to-ask-an-ai) and [What a person checks before building it in](#what-a-person-checks-before-building-it-in)
- If you are the AI writing it, read everything, and finish with the [definition of done](#definition-of-done)

## How to ask an AI

Have the hell-audit repository at hand and, in that folder, ask the AI as follows. Replace the `<…>` parts.

```text
Read all of docs/module-dev_en.md and, following its rules, make an external module for hell-audit.

- Target: <name and version of the software, URL of its official documentation>
- id: <author>-<name>
- License: <MIT, for example>
- What I want to know: <is it running, is the version old, are there dangerous settings, ...>
- What counts as a problem: <e.g. warning when stopped, critical when there is no authentication>
- Real output taken on a target server: <paste it, with secrets, addresses and host names replaced>

If the form or meaning of some output is unclear, ask me instead of guessing.
At the end, go through the "Definition of done" one by one and show me the commands you ran and their results.
```

Real output matters most. Without it, the AI has to imagine what the output looks like.

## Layers of modules

| Layer | Form of the id | Location | On/off |
| --- | --- | --- | --- |
| Core | `sshd` | `crates/modules/src/` | always runs |
| Bundled | `nginx` | `crates/modules/src/bundled/` | can be turned off |
| **External** | `acme-widget` (always contains `-`) | `contrib/acme-widget/` | can be turned off |

All of them implement the same `Module` trait. Making an external module may change only these three places. Do not change `crates/core` or other modules.

1. `contrib/<id>/` (a new folder)
2. one dependency line in `crates/modules/Cargo.toml`
3. one registration line in `crates/modules/src/external.rs`

`Cargo.lock` is updated by cargo.

## Where the code runs

```mermaid
flowchart LR
  subgraph S["Audited server (root)"]
    direction TB
    D["detect<br>is the target there?"] --> C["collect<br>gather output"] --> P["parse<br>turn it into facts"]
  end
  subgraph M["Audit server"]
    E["evaluate<br>produce findings"]
  end
  P -- "report (facts only)" --> E
```

| Function | Job | What it may do |
| --- | --- | --- |
| `manifest` | return the declaration | only return a `static` value |
| `detect` | see whether the target is installed | `host.has_command`, `host.exists` |
| `collect` | gather output and files, without interpreting them | only functions of `HostCtx` |
| `parse` | turn the text into facts | compute only (no server, clock or randomness) |
| `evaluate` | produce findings from the facts, earlier facts and the policy | compute only; the time is `input.now` |

## Rules

An external module becomes part of the agent, which runs as root. These rules must always hold. "Checked by" is what notices when a rule is broken.

| # | Rule | Checked by |
| --- | --- | --- |
| 1 | Never change the server. No command or argument that writes, starts, stops or reloads anything | a person |
| 2 | Touch the server only through `HostCtx`. No `std::fs`, `std::process`, `std::net`, environment variables or threads | clippy |
| 3 | No network access, including command arguments that make the command query something outside | clippy (arguments: a person) |
| 4 | List every command in `commands`, by name only, without a path | refused at run time |
| 5 | Command arguments and paths to read are constants in the code. Never put values read on the server in them. No `sh -c` | types (program names and paths), a person (arguments) |
| 6 | No secrets in the report. No tokens, passwords, URL queries, log text or whole configuration files in `Data` | `secrets` of the sample |
| 7 | Pass text an attacker can write (user names, paths, User-Agents) through `clean(text, length)`, and cut things with many kinds with `tools::top`. Facts are at most 128 KiB | size: `check` of the sample |
| 8 | Never turn "unknown" into "no problem". Unknown values and missing items are `ModuleError::Parse` | tests you write |
| 9 | No `unwrap`, `expect`, `panic!`, `x[i]` or `unsafe` (in tests all but `unsafe` are fine) | clippy, the compiler |
| 10 | Put `#[serde(deny_unknown_fields, default)]` on the policy struct. No key named `enabled` | `check` of the sample (`enabled`: a person) |
| 11 | Add no dependencies. You may use `hell-audit-core`, `serde`, `serde_json` and `time` (the workspace ones) | a person; the self-audit catches `build.rs`, proc-macros, `git` and `path` |
| 12 | Do not switch these checks off with `#[allow(...)]` or similar | the self-audit |

clippy uses [contrib/clippy.toml](../contrib/clippy.toml); the self-audit is [tools/self-audit.sh](../tools/self-audit.sh). Both exist to catch mistakes. They do not stop malicious code.

## Steps

### 1. Copy the sample

```bash
cp -R contrib/example-service contrib/acme-widget
```

In `contrib/acme-widget/Cargo.toml`, set `name` to `hell-audit-module-acme-widget` `description` to a description of the target, and `license` to the license of your module ([License](#license)). Leave the other lines as they are (the self-audit fails if `[lints] workspace = true` is gone).

### 2. Write the declaration

```rust
static MANIFEST: Manifest = Manifest {
    id: "acme-widget",
    version: 1,
    title: "widget の状態",
    commands: &["widgetctl"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Daily,
};
```

| Field | Rule |
| --- | --- |
| `id` | `<author>-<name>`. Starts with a lowercase letter; only lowercase letters, digits and `-`; up to 40 characters. Same as the folder name. Never changed later |
| `version` | Starts at 1. Raise it by 1 when the form or meaning of `Data` changes. Earlier facts of another version are no longer compared |
| `title` | A short description shown in the list (in Japanese, like the other modules) |
| `commands` | Names of all commands it runs. They are searched for in `/usr/sbin`, `/usr/bin`, `/sbin` and `/bin`, in that order. `/usr/local/bin` is not searched |
| `families` | `Debian` means Ubuntu; `Rhel` means RHEL, Rocky Linux, AlmaLinux and so on. Leave out systems you have not checked |
| `privilege` | `Root` needs root, `User` does not |
| `interval` | Use `Daily` (not used for now) |

### 3. Collect

```rust
fn detect(&self, host: &HostCtx) -> Availability {
    if host.has_command("widgetctl") {
        Availability::Ready
    } else {
        Availability::Missing("widget が入っていない".into())
    }
}

fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
    let status = CommandSpec::new("widgetctl").args(["status", "--json"]);
    Ok(RawOutput::new()
        .with("status", host.run(status)?.stdout)
        .with_ok("config", host.read("/etc/widget.conf", 64 * 1024)))
}
```

Use `?` for things without which nothing can be judged (the module becomes `failed`). Use `with_ok` for things you can do without. `HostCtx` remembers failures and they appear in `errors` of the report.

Functions of `HostCtx`. Paths are `&'static str`, so only constants in the code can be passed.

| Function | Returns |
| --- | --- |
| `os()` | `OsInfo` (`id`, `version_id`, `family`) |
| `has_command(name)` | whether a declared command is installed |
| `run(CommandSpec)` | `CommandOutput` (`code`, `stdout`, `stderr`) |
| `exists(path)`, `modified(path)` | whether it exists, when it was last written |
| `read(path, limit)` | the contents; fails above the limit (bytes) |
| `read_tail(path, limit)` | only the end, and whether the start was cut. For logs |
| `read_matching(dir, suffix, limit)` | contents of the files directly inside whose names match |
| `read_in_subdirs(dir, file, limit)` | folder name and contents for `dir/*/file` |
| `list_files(dir)` | paths of the files directly inside, and where links point |
| `sha256(path, limit)`, `sha256_dir(dir, suffix, limit)` | hashes, to see changes without sending the contents |
| `process_exe(pid)` | location of a process's executable |

The defaults of `CommandSpec` are 120 seconds, 8 MiB of standard output, and success only for exit code 0. Use `.arg` and `.args` for arguments, and `.timeout(Duration)`, `.max_output(bytes)`, `.ok_codes(&[0, 3])` and `.env(name, value)` to change them. No shell is involved, so `|`, `*` and `$` do nothing.

`hell_audit_core::tools` has `journal()` (journalctl for the last 24 hours), `top(counts, n)`, `list(counts, n)`, `parse_network` and `contains`.

#### Differences between distributions

If collecting differs, branch on `host.os().family` inside `collect`. Keep the output of `parse` (`Data`) in one form and keep OS differences out of `evaluate`.

```rust
let log = match host.os().family {
    OsFamily::Rhel => "/var/log/widget/widget.log",
    _ => "/var/log/widget.log",
};
```

### 4. Turn it into facts

`Data` is the only thing that reaches the audit server. Put in only what the evaluation uses.

- Make things that could not be read `None` in an `Option`; do not mix them with "absent" or `0`
- Add numbers whose trend matters with `Facts::new(&data)?.metric("failed_jobs", Some(n))`. They appear in the trends of the report
- When counting "the last 24 hours", cut by the time in the log. The agent runs once a day

### 5. Produce findings

```rust
Finding::new(Severity::Warning, "widget_down", "", "widget が止まっている")
```

| Severity | Use it when |
| --- | --- |
| `Critical` | someone should act now, such as a service open to the outside without authentication |
| `Warning` | leaving it will cause trouble |
| `Info` | it is only for information and does not count as a problem |

- `code` has only lowercase letters, digits and `_`. Never change its meaning later. Start it with a word that sets it apart from other modules (`widget_…`)
- `subject` says what the finding is about (a job name, for example), or is empty. Do not produce two findings with the same `code` and `subject`. Host, module, code and subject decide whether a problem is the same one, so put values that change every day (counts, times) in `message`, not `subject`
- `message` is one sentence saying what is happening, in Japanese like the rest of the output
- Compare with the previous report using `input.previous::<Data>()`. When it is `None` (first report, or another version), say nothing
- Make thresholds policy keys with defaults. Users write them in `[modules.acme-widget]` of `policy.toml`

### 6. Write tests

Replace the sample's `tests`. These four are required.

1. `check(&Widget, Layer::External)` is empty (the rules hold)
2. Output of a healthy server gives no findings
3. Output of a server with problems gives the expected `code`s
4. `parse` returns `Err` for unknown output

```rust
let host = FakeHost::new(&[("/etc/os-release", "ID=ubuntu\nID_LIKE=debian\n")])?;
let sample = Sample {
    host: &host,
    runner: FakeRunner::new().on("widgetctl status", 0, OUTPUT_FROM_A_REAL_SERVER),
    secrets: &["s3cr3t-token"],      // put it in the output, to check it stays out of the report
    policy: json!({}),
};
let checked = sample.check(&Widget)?; // if rules are broken, Err has the list
```

Decide the expected results from the target's specification and the conditions you were given. Do not copy what the code printed. Take the output from a real server and replace secrets, addresses and host names (use addresses such as `192.0.2.1`).

### 7. Build it in

One line in `[dependencies]` of `crates/modules/Cargo.toml`.

```toml
hell-audit-module-acme-widget = { path = "../../contrib/acme-widget" }
```

One line in `crates/modules/src/external.rs` (`-` in the crate name becomes `_`).

```rust
pub(crate) fn register(set: ModuleSet) -> ModuleSet {
    set.external(hell_audit_module_acme_widget::Widget)
}
```

Rebuild and replace **both** the agent and the audit server. With only one of them, the audit server reports `module_unknown` or `module_absent`.

### 8. Describe it

In `contrib/acme-widget/README.md`, write what it looks at, the commands it runs and files it reads, a table of findings (code, severity, condition, policy key), the systems and target versions you checked, and the license. Do not add it to the specification or the module list, which cover only core and bundled modules.

## Definition of done

It is finished when all of these hold. The AI shows the commands it ran and their results to the person who asked.

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`. Registered modules are also checked automatically by `crates/modules/tests/contract.rs`
- [ ] `cargo run -q -p hell-audit -- modules` lists it as `外部` (external)
- [ ] Only `contrib/<id>/` and the two registration lines (and `Cargo.lock`) changed
- [ ] On a disposable Linux with the target installed, `sudo hell-audit-agent collect --module <id> --output report.json` ran, and `report.json` has correct values and no secrets
- [ ] It becomes `skipped` on a server without the target
- [ ] `contrib/<id>/README.md` exists

If it could not be run on Linux, say it was not checked. Do not claim it works.

## What a person checks before building it in

**An external module runs as root.** Building one in is the same as giving its author root on all your servers. Passing the automatic checks does not prove it harmless.

1. Read all of `contrib/<id>/`. It should be one file of a few hundred lines. Refuse it if it is too big to read or hard to follow
2. Look at `commands` and the arguments. Refuse anything that changes the target, talks to the outside, or can run arbitrary code (`sh`, `python3`, `curl` and the like)
3. `Cargo.toml` has no more dependencies than the sample
4. `Data`, which goes into the report, holds nothing that must not leave the server
5. `license` in `Cargo.toml` and the license in the README agree, and suit how you use it (above all, whether you give executables with it built in to others)

A module cannot be built in directly from a git URL or crates.io. Its source is copied into `contrib/`, so that what you read is what goes in and the version never changes silently. There is no plugin mechanism that loads executables later, for the same reason.

## On and off

Once built in, a module runs unless you say otherwise. Turn it off in either place.

```toml
# server: /etc/hell-audit/agent.toml (not collected; with Ansible, hellaudit_modules)
[modules]
acme-widget = false
```

```toml
# audit server: policy.toml (not used even if it arrives)
[modules.acme-widget]
enabled = false
```

Details are in the [specification](SPEC_en.md#turning-modules-on-and-off).

## Compatibility

- hell-audit is before 1.0, and the `Module` trait and `HostCtx` may change. Changes are written in `changelog.md`, and modules inside `contrib/` are fixed in the same change. For modules kept elsewhere, the compiler tells you when you copy them in again
- Raise `version` when the form of the facts (`Data`) changes. Do not change the meaning of a finding's `code`; add a new `code`
- An external module cannot read the facts of other modules. Correlation (`Correlation`) belongs to hell-audit itself

## License

hell-audit is under either MIT or Apache-2.0, at your choice ([LICENSE-MIT](../LICENSE-MIT), [LICENSE-APACHE](../LICENSE-APACHE)). So is the sample, so you may copy, change and distribute it. When you distribute a module that still contains parts of the sample, follow the terms of the license you chose. For MIT, include hell-audit's copyright notice and permission notice (the full text of `LICENSE-MIT`).

The author of a module chooses its license and writes it, in SPDX form (`MIT`, `Apache-2.0` and so on), in `license` of `Cargo.toml` and in the README. If unsure, use `MIT OR Apache-2.0` like hell-audit. An AI does not choose the license itself; it asks the person who requested the module. When copying code from other software, check that its license allows it, and write where it came from in the README.

## Common mistakes

| Mistake | Instead |
| --- | --- |
| Hiding a failed `host.run(...)` with `unwrap_or_default()` | `?` or `with_ok`. Empty output looks like "no problem" |
| A stopped service has a non-zero exit code and the module becomes `failed` | Add the meaningful codes, as in `.ok_codes(&[0, 3])` |
| Turning an unknown state into `_ => false` | `_ => return Err(ModuleError::Parse(...))` |
| Reading the clock in `evaluate` | Use `input.now` |
| Returning `Ready` although the target is not installed | `Missing(reason)` in `detect`. Not being installed is not a problem |
| Deciding "the version is old" from a version number in the code | Keep the version as a fact and make the limit a policy key |
| Putting a count in `subject` | Put it in `message`. In `subject` it becomes a "new problem" every day |
