# Security policy

[日本語](SECURITY_ja.md)

## Reporting a vulnerability

Please do not write about a vulnerability in a public issue or pull request. Use GitHub's private reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. Only the maintainer can read the report. English and Japanese are both fine.

It helps to include:

- The version or commit, and the OS of the audited server or the audit server
- What an attacker needs (for example, being able to send web requests, or a local user on an audited server) and what they gain
- Steps or a small input that reproduces it

Do not include real reports, logs, tokens, addresses or host names. Replace them with made-up values.

## What happens next

This is a personal project, so there is no guaranteed response time and no bounty. Reports are read and answered as soon as possible. Once a fix is ready, the problem is published as a GitHub security advisory. Please keep the details private until then. Tell us if you want to be credited.

## Supported versions

Only the latest version on `main` is fixed. Fixes are not made for older versions.

## In scope

- `hell-audit-agent`, which runs as root on the audited servers: running unintended commands, writing outside its output, leaking secrets into the report
- Input an attacker can write (logs, file names, reports from a compromised server) that hides findings, breaks the evaluation, or acts as markup or instructions in reports, notifications or MCP answers
- The Ansible roles: unsafe permissions, a defence that can be bypassed, or being locked out of a server in a way the documents do not describe

## Out of scope

- The limits already written in the [guides](docs/README.md), unless you found a way to make them worse
- External modules that someone else made and keeps elsewhere. Please tell their author
- Vulnerabilities in dependencies that do not affect hell-audit. If they do affect it, please report them
- Problems in hell-mon. Please report them to [hell-mon](https://github.com/miru/hell-mon)
