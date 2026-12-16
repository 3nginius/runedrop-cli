# Security

## Reporting a vulnerability

Please don't open a public issue for a security problem. Report it privately instead:

- on GitHub, from this repository's **Security** tab, with **Report a vulnerability**; or
- through the form at <https://runedrop.app/report/>, choosing "Something else".

Say what you found, how to reproduce it, and which version or commit you tested. We will
confirm that we received it and tell you what happens next. Once a fix has shipped we're glad to
credit you, if you want that.

## What's in scope

- The encryption core in `crates/core`, and any way the protocol in `docs/PROTOCOL.md` fails to
  protect file contents, names or keys.
- The `runedrop` program in `crates/cli`: how it stores the API key, writes downloaded files and
  talks to the server.
- The release signatures (`docs/release-signers`).

Problems with runedrop.app itself can be reported the same way.

## Supported versions

Fixes go into the latest release. The newest version is always on
<https://runedrop.app/command-line/>.
