# hark

hark is a fast, validating, recursive DNS resolver

Things:
- DNSSEC validation with traditional RSA, ECDSA, Ed25519 and post-quantum ML-DSA-44 signatures
- Post-quantum downgrade refusal, with one-shot TCP for zones signed with large algorithms
- Opportunistic encryption over TLS and QUIC
- QNAME minimization, DNS64, serve-stale, prefetch, and stub zones
- Aggressive use of NSEC/NSEC3 for synthesized records
- Hedged queries across nameservers
- Anti-spoofing and hardening against published attacks on resolvers
- Memory safety: release builds keep all of zig's bounds, overflow, and tag checks
- Extreme memory efficiency and discipline
- Deterministic simulation testing under seeded chaos
- Zero dependencies

Not in hark: rate limiting for clients, encryption to clients, use of more than one core, live config reload.

## Install

Download a binary and `hark.service` from the [latest release](../../releases/latest), then:

```console
sudo install -m755 hark-*-linux /usr/local/bin/hark
sudo install -m644 hark.service /etc/systemd/system/
sudo systemctl enable --now hark
dig @127.0.0.1 example.com +dnssec    # the ad flag means it validated
```

On NixOS, import the flake's module and enable `services.hark`.

To use it, set `DNS=127.0.0.1` and `Domains=~.` in `/etc/systemd/resolved.conf`, or `nameserver 127.0.0.1` in `/etc/resolv.conf`.

hark reads `/etc/hark/hark.toml` if it exists. By default it answers only the local machine. [`hark.toml.example`](hark.toml.example) lists every setting.

## Building

Requires Zig 0.17 and Linux 4.12+. `nix develop` gives Zig and the Go the live harness runs on.

```console
zig build -Doptimize=ReleaseSafe                  # zig-out/bin/hark
zig build test                                    # unit tests and every scenario replayed
nix develop -c sh -c 'cd test && go test ./...'   # the live harness
```

The bench in `bench/` sets resolvers against each other. Run it in `nix develop .#bench` on an idle machine.

## Releases

Each release is built twice, by CI and apart from it, and published only if the two builds match byte for byte. The checksums are signed with a hardware key, listed in [`release/allowed_signers`](release/allowed_signers):

```console
ssh-keygen -Y verify -f allowed_signers -I hark -n file -s SHA256SUMS.sig < SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

Building a tag with `"$(release/zig)" build release` gives the same bytes.
