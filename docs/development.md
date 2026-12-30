# Development

## Setup

Windows 10 22H2 or Windows 11, x64.

1. **C++ build tools** (Rust on Windows links with them). In an administrator terminal:

   ```powershell
   winget install Microsoft.VisualStudio.2022.BuildTools --override "--passive --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
   ```

2. **Rust's MSVC toolchain, only in this folder.** It does not change the machine's default toolchain:

   ```powershell
   rustup override set stable-x86_64-pc-windows-msvc
   rustup component add rustfmt clippy --toolchain stable-x86_64-pc-windows-msvc
   ```

   To check: `rustc -vV` inside the repo shows `host: x86_64-pc-windows-msvc`.

Always build from this folder and without `RUSTFLAGS`: `.cargo/config.toml` puts the Visual C++ libraries inside the program, and without it the release build stops.

Npcap is neither included nor redistributed with Ackwatch. Whoever wants to capture packets installs it on their own from npcap.com. Building does not need its SDK: the library is loaded when a capture starts.

The service, ETW and pktmon need an elevated terminal. Npcap does not, unless it was installed for administrators only.

## What is where

| Folder | What it is |
| --- | --- |
| `crates/controller-app` | The interface: window, overlay, icon and notice. Builds `ackwatch.exe` |
| `crates/controller-engine` | The engine: decides and calculates without knowing Windows |
| `crates/controller-win` | Everything that talks to Windows, including the firewall filters |
| `crates/controller-protocol` | The messages between engine and interface |
| `crates/controller-cli` | The engine without an interface, for development |
| `crates/controller-dissect` | Reads what a packet says. No `unsafe` and nothing else but bytes |
| `fuzz` | Looks for data that breaks what reads it. Not part of the program |
| `tools/measure.ps1` | Measures Ackwatch's processor and memory use |
| `tools/sign.ps1` | Signs a version, so that Ackwatch can update itself with it |

## Before pushing changes

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

They pass without administrator and without Npcap. GitHub runs the same, plus the engine's performance, that [`fuzz`](#looking-for-what-breaks-it) still builds and, for the dependencies, their licenses and known vulnerabilities.

The comparison between capturing with Windows and with Npcap needs both and administrator, and sends packets to the router: `cargo test -p controller-win --test pktmon_live -- --ignored --nocapture --test-threads 1`. If a firewall does not let the test out, set `NODE` to the path of a Node that it does.

The firewall tests that need administrator are only run by hand: `cargo test -p controller-win --lib -- --ignored --test-threads 1 live_`, with `CONTROLLER_SIMPLEWALL` set to `yes` or `no`. One of them blocks for a few seconds whatever is opened at that moment; what is already open stays connected. `live_nothing_is_left_of_what_was_installed` is not for a computer in use: it installs Ackwatch and removes it for real, so it refuses unless told where the program is, and if there is anything of Ackwatch there. GitHub runs it on each change.

## Looking for what breaks it

`fuzz` throws damaged data at everything that reads what comes from outside: packets, captures, orders to the service, downloaded lists and saved files. GitHub does it, by hand and for two hours, since it needs Linux and the nightly Rust:

```powershell
gh workflow run fuzz.yml
```

Do it before publishing a version that changes one of those readers. If something breaks, the run fails and keeps the data that did it: write a test with it, and then fix it. The repository is public, and so is the run.

What the engine is told by Windows and asked through the pipe has a test of its own, which can be made longer: `$env:ROUNDS = 2600; cargo test -p controller-engine --test hostile` takes about a minute.

## Publishing a version

The number is in `Cargo.toml`. The last part goes up with each version, whatever it brings; what each one brought is in the [changelog](../CHANGELOG.md), and which phases are finished, in the [plan](action-plan.md#where-we-are).

1. Change it there, in the [README](../README.md) and in the [plan](action-plan.md), and build so that `Cargo.lock` follows.
2. Write what is new in the [changelog](../CHANGELOG.md).
3. With `main` pushed and green, tag it:

   ```powershell
   git tag -a v0.4.0 -m "Ackwatch 0.4.0"
   git push origin v0.4.0
   ```

4. For it to be downloaded, on that tag:

   ```powershell
   gh workflow run release.yml --ref v0.4.0
   ```

   GitHub builds it, packs it with the [licenses](../about.toml) of what goes inside, and leaves a draft in Releases with what the changelog says since the last version published. Nobody else sees it until it is published: download it and try it first, with the [checklist](release-checklist.md#download).

5. Sign that same file and add the signature to the draft, **before publishing it**. Without it, Ackwatch refuses to update. It needs PowerShell 7 and [the key](#the-key):

   ```powershell
   pwsh tools/sign.ps1 ackwatch-0.4.0-windows-x64.zip
   gh release upload v0.4.0 ackwatch-0.4.0-windows-x64.zip.sig
   ```

6. Publish it. From then on, whoever has 0.4.0 or later and said yes to looking is told about it. 0.3.6 is told too, but it looks for a file with the earlier name and has to be [changed by hand](user-guide.md#coming-from-net-controller):

   ```powershell
   gh release edit v0.4.0 --draft=false
   ```

### The key

It is in the Windows account of who publishes, and its public half in `KEY`, in `crates/controller-win/src/update.rs`. It is not in GitHub on purpose: whoever got into the account could publish a program, but not make anybody's Ackwatch take it.

- **Keep a copy** away from this computer: `pwsh tools/sign.ps1 -Backup key.p8` asks for a password for it, of 12 characters or more. `-Restore` brings it to another one.
- **If it is lost**, make another with `-New`, write what it says in `KEY` and sign the sample of the tests again. The versions already out will not accept the next one: it has to be downloaded by hand once.
- **If somebody else gets it**, the same, and say it in Releases.

Never hand out what is built on your own computer: it carries the paths of its folders, with the name of the user.

The images of the README use made-up programs and addresses: never a real screen, which would show who the computer talks to.
