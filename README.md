# runedrop

The open-source command-line client for [RuneDrop](https://runedrop.app), end-to-end encrypted file
sharing.
Send files and folders as links from a terminal, download links, and work with your Drive, the
private storage of a paid account. Files are encrypted and decrypted on your computer, and the
server only ever stores ciphertext.

It runs on Windows, macOS and Linux, on x86-64 and ARM64.

This repository has the program, the encryption core it shares with the website, and the
protocol specification:

| Path | What it is |
|---|---|
| [`crates/cli`](crates/cli) | The `runedrop` program |
| [`crates/core`](crates/core) | Protocol v1: key derivation, chunk encryption, the manifest, account vault and API key logic. The website runs the same code compiled to WebAssembly. |
| [`docs/PROTOCOL.md`](docs/PROTOCOL.md) | The protocol, in enough detail to write a second implementation |
| [`scripts/verify-vectors.mjs`](scripts/verify-vectors.mjs) | A second implementation in JavaScript, which checks the test vectors |
| [`docs/release-signers`](docs/release-signers) | The public key that signs releases |

## Install

On macOS and Linux:

```sh
curl -fsSL https://runedrop.app/install.sh | sh
```

On Windows, in PowerShell:

```powershell
irm https://runedrop.app/install.ps1 | iex
```

The script downloads the file for your system, checks its SHA-256 and puts it in `~/.local/bin`, or
in `%LOCALAPPDATA%\Programs\RuneDrop` on Windows. Set `RUNEDROP_DIR` to choose another folder. It
needs no `sudo` and no administrator. Run it again to update, and delete the file to remove it. You
can [read](https://runedrop.app/install.sh) [both](https://runedrop.app/install.ps1) before you run
one.

### Download the file yourself

Download the file for your system from [runedrop.app/command-line](https://runedrop.app/command-line/)
or from [Releases](https://github.com/3nginius/runedrop-cli/releases). It is a single file with
nothing else to install.

| System | File |
|---|---|
| Windows, x86-64 | `runedrop-<version>-windows-x86_64.exe` |
| macOS, Apple silicon | `runedrop-<version>-macos-aarch64` |
| macOS, Intel | `runedrop-<version>-macos-x86_64` |
| Linux, x86-64 (static) | `runedrop-<version>-linux-x86_64` |
| Linux, ARM64 (static) | `runedrop-<version>-linux-aarch64` |

### Check the signature

Every release has a `SHA256SUMS` file and an SSH signature of it, `SHA256SUMS.sig`. Check the
signature, then check your file against the sums. On Linux:

```sh
echo 'releases@runedrop.app namespaces="file" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDUDzQbG9BQ3MPqkmVCY+1XtsSqzI/9RU7B3gb0Q2t8A' > runedrop-signers
v=0.2.2
base=https://runedrop.app/downloads/cli/$v
curl -fLO "$base/runedrop-$v-linux-x86_64" -O "$base/SHA256SUMS" -O "$base/SHA256SUMS.sig"
ssh-keygen -Y verify -f runedrop-signers -I releases@runedrop.app -n file -s SHA256SUMS.sig < SHA256SUMS
grep linux-x86_64 SHA256SUMS | sha256sum -c
```

On macOS use `shasum -a 256 -c` in the last line. The download page has the same steps for
PowerShell on Windows. The key line above is also in [`docs/release-signers`](docs/release-signers)
and on the download page, so you can compare all three.

### Put it on your path

On Linux and macOS:

```sh
chmod +x runedrop-0.2.2-linux-x86_64
sudo mv runedrop-0.2.2-linux-x86_64 /usr/local/bin/runedrop
runedrop --version
```

On Windows, put it in a folder on your `PATH` and name it `runedrop.exe`.

### Build from source

You need Rust 1.95 or later.

```sh
git clone https://github.com/3nginius/runedrop-cli
cd runedrop-cli
cargo build --release --locked -p runedrop-cli
```

The binary is `target/release/runedrop-cli` (`runedrop-cli.exe` on Windows). Releases ship the
same binary renamed to `runedrop`. The Linux releases are static builds for
`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`; see
[the CI workflow](.github/workflows/ci.yml) for exactly how each one is built.

## Use

```sh
runedrop login                                   # store an API key (input is hidden)
runedrop send report.pdf photos/                 # prints the link when the upload is done
runedrop get "https://runedrop.app/d/…#…" -o downloads
runedrop links                                   # links sent from this computer
runedrop delete <link or id>                     # stop a link sent from this computer
```

Put a link in quotes when you download it. The part after `#` is the key, and without it the
files can't be decrypted.

### Downloading

The names in a link are chosen by whoever sent it, so `get` shows them first, with where they will
be written, and asks before it downloads anything. Where nobody can answer, as in a script, pass
`--yes`.

| Option | Effect |
|---|---|
| `-o <FOLDER>` | Where to write the files |
| `--yes`, `-y` | Download without asking. Needed when there is no terminal |
| `--force` | Write into a folder that has other things in it, and over files that are already there |
| `--hidden` | Write names that start with a dot into a folder that has other things in it |
| `--password-file <FILE>` | Read the link's password from a file |

A link of one file is written into the folder you name, or the current one. A link of several
files or of folders gets a folder of its own: the one you name with `-o`, or a new
`runedrop-<start of the id>` folder in the current one.

### Sending

| Option | Effect |
|---|---|
| `--temporary` | The link ends 10 days after its last download. Links from accounts without a plan always work this way. |
| `--keep` | The link stays until you delete it. This is the default on a plan that keeps files. |
| `--expires <TIME>` | The link ends after this long, from `5m` to `7d`, for example `30m`, `12h` or `7d` |
| `--downloads <N>` | The link ends after this many downloads |
| `--password`, `--password-file <FILE>` | Protect the link with a password as well |
| `--no-note` | Don't add the link to the account's list of sent links |
| `--json` | Print the result as JSON |

A temporary link holds up to 5 GiB, and a kept one up to 100 GiB.

### Drive

```sh
runedrop files ls [PATH]                         # --trash lists the Trash
runedrop files put invoices/ --to Work
runedrop files get Work/invoices -o .
runedrop files mkdir Work/2026
runedrop files mv Work/draft.txt Work/final.txt
runedrop files rm Work/old.txt                   # --for-good skips the Trash
runedrop files restore old.txt
runedrop files share Work/invoices --expires 7d  # several paths become one link
runedrop files shares
runedrop files unshare <link or id>
```

A share link lasts from `1h` to `365d`, or `never`, and 7 days if you don't say. It can also end
after a number of downloads (`--downloads`) and have a password (`--password`).

### API keys

Sending and your Drive need an API key, which comes with every paid plan. Downloading a link
doesn't. Make a key on your [account page](https://runedrop.app/account/), then run
`runedrop login` once. The key is saved where only your user can read it:

| System | Where |
|---|---|
| Windows | `%APPDATA%\RuneDrop\key` |
| macOS | `~/Library/Application Support/RuneDrop/key` |
| Linux and others | `$XDG_CONFIG_HOME/runedrop/key`, or `~/.config/runedrop/key` |

You can also pass the key in the `RUNEDROP_KEY` environment variable or with `--key-file`, which
suits scripts and CI. `runedrop logout` deletes the saved key, and `runedrop whoami` shows which
account and key are in use. The [API documentation](https://runedrop.app/developers/) covers keys,
their access levels and limits.

## How the encryption works

Every link has its own random 32-byte secret. It sits in the link after the `#`, which browsers
and this program never send to the server. All keys are derived from it with HKDF-SHA-512.
Files are cut into 1 MiB chunks, and each chunk is encrypted with AES-256-GCM under a nonce made
from its position, so a chunk that is changed, moved, dropped or added fails to decrypt. File
names, sizes, types and SHA-256 fingerprints go in a manifest, encrypted with a key of its own.
A password, if the link has one, is stretched with Argon2id (64 MiB, 3 passes) and mixed into
the keys.

A link's files are protected by symmetric cryptography alone. The one place public-key
cryptography appears is the note that adds a link sent by this program to your account's list:
it is sealed with X25519 to a key only your account's vault can open. `--no-note` skips it.

[`docs/PROTOCOL.md`](docs/PROTOCOL.md) has the full design, including accounts, the Drive ("My files"
there) and API keys, and what it does not protect against.

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
node scripts/verify-vectors.mjs --no-wasm        # needs Node.js 24 or later
```

`cargo test` checks the core against the test vectors in
[`crates/core/tests/vectors`](crates/core/tests/vectors). `verify-vectors.mjs` derives the same
values again with Node's own crypto and none of the Rust code. The vectors are fixed for protocol
v1: if one of them changed, links that already exist would stop opening.

This repository is published from RuneDrop's main repository, which also holds the server and
the website. Issues and pull requests are welcome here.

## Links

- [runedrop.app](https://runedrop.app)
- [Guides](https://docs.runedrop.app), including one for [the command line](https://docs.runedrop.app/command-line/)
- [API documentation](https://runedrop.app/developers/)
- [Security policy](SECURITY.md)

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without
any additional terms or conditions.
