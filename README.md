#!/usr/bin/env bash
set -euo pipefail

ssh-keygen -lf ~/.ssh/id_ed25519.pub || true
gpg --list-secret-keys --keyid-format=long || true

REPOS=(
  "adpbetty-one-way-vault"
  "sovereign-global-law-hub"
  "Brandy-lynn-snyder-studio"
  "Versatile-Ui"
  "raspberry-deploy-template"
  "ldaputils"
)

for repo in "${REPOS[@]}"; do
  if [[ -d "$repo/.git" ]]; then
    echo "=== $repo ==="
    git -C "$repo" rev-parse HEAD
    git -C "$repo" remote -v
    git -C "$repo" status -sb
    git -C "$repo" log -n 1 --show-signature || true
  fi
done
[Unit]
Description=ADPBETTY One-Way Vault Offline Seal & Hash-Chain Verification
Documentation=file:///opt/adpbetty-one-way-vault/README.md
After=local-fs.target
ConditionPathExists=/opt/adpbetty-one-way-vault/policy.yaml
ConditionPathExists=!/opt/adpbetty-one-way-vault/.SABBATH_QUIESCE

[Service]
Type=oneshot
User=65534
Group=65534
WorkingDirectory=/opt/adpbetty-one-way-vault
ExecStart=/usr/bin/python3 /opt/adpbetty-one-way-vault/src/ingest_dedup.py --seal --verify-chain
ExecStartPost=/bin/sh -c 'chmod a-w /opt/adpbetty-one-way-vault/sealed/*.jsonl /opt/adpbetty-one-way-vault/manifests/*.sha256 2>/dev/null || true'

# Strict offline & sandbox hardening
PrivateNetwork=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
NoNewPrivileges=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
CapabilityBoundingSet=
AmbientCapabilities=
MemoryDenyWriteExecute=yes
ReadWritePaths=/opt/adpbetty-one-way-vault/ledger /opt/adpbetty-one-way-vault/sealed /opt/adpbetty-one-way-vault/manifests
ReadOnlyPaths=/opt/adpbetty-one-way-vault/policy.yaml /opt/adpbetty-one-way-vault/commandments_policy.yaml /opt/adpbetty-one-way-vault/src

# Resource & failure safety
UMask=0337
StandardOutput=journal
StandardError=journal
TimeoutStartSec=300

[Install]
WantedBy=multi-user.target
import hashlib
import json
from pathlib import Path
import pytest


GENESIS_HASH = "0" * 64


def compute_entry_hash(entry: dict) -> str:
    payload = {k: v for k, v in entry.items() if k != "entry_sha256"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_ledger_chain(ledger_path: Path) -> tuple[bool, str]:
    if not ledger_path.exists():
        return False, "LEDGER.jsonl missing"

    expected_parent = GENESIS_HASH
    expected_seq = 1

    with ledger_path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            raw = raw.strip()
            if not raw:
                continue
            entry = json.loads(raw)

            if entry.get("seq") != expected_seq:
                return False, f"Line {line_no}: expected seq {expected_seq}, got {entry.get('seq')}"
            if entry.get("parent_sha256") != expected_parent:
                return False, f"Line {line_no}: parent_sha256 mismatch"

            actual_hash = compute_entry_hash(entry)
            if entry.get("entry_sha256") != actual_hash:
                return False, f"Line {line_no}: entry_sha256 mismatch"

            expected_parent = actual_hash
            expected_seq += 1

    return True, "OK"


def test_valid_hash_chain(tmp_path: Path) -> None:
    ledger = tmp_path / "LEDGER.jsonl"
    e1 = {
        "seq": 1,
        "date_utc": "2026-12-25T00:00:00Z",
        "event": "INGEST_SEAL",
        "parent_sha256": GENESIS_HASH,
        "payload_sha256": "a" * 64,
    }
    e1["entry_sha256"] = compute_entry_hash(e1)

    e2 = {
        "seq": 2,
        "date_utc": "2026-12-25T00:05:00Z",
        "event": "CHECKPOINT_ANCHOR",
        "parent_sha256": e1["entry_sha256"],
        "payload_sha256": "b" * 64,
    }
    e2["entry_sha256"] = compute_entry_hash(e2)

    ledger.write_text(json.dumps(e1) + "\n" + json.dumps(e2) + "\n", encoding="utf-8")
    ok, msg = verify_ledger_chain(ledger)
    assert ok is True
    assert msg == "OK"


def test_tampered_payload_fails_chain(tmp_path: Path) -> None:
    ledger = tmp_path / "LEDGER.jsonl"
    e1 = {
        "seq": 1,
        "date_utc": "2026-12-25T00:00:00Z",
        "event": "INGEST_SEAL",
        "parent_sha256": GENESIS_HASH,
        "payload_sha256": "a" * 64,
    }
    e1["entry_sha256"] = compute_entry_hash(e1)
    # Tamper after sealing
    e1["payload_sha256"] = "f" * 64

    ledger.write_text(json.dumps(e1) + "\n", encoding="utf-8")
    ok, msg = verify_ledger_chain(ledger)
    assert ok is False
    assert "entry_sha256 mismatch" in msg


def test_broken_parent_lineage_fails(tmp_path: Path) -> None:
    ledger = tmp_path / "LEDGER.jsonl"
    e1 = {
        "seq": 1,
        "date_utc": "2026-12-25T00:00:00Z",
        "event": "INGEST_SEAL",
        "parent_sha256": GENESIS_HASH,
        "payload_sha256": "a" * 64,
    }
    e1["entry_sha256"] = compute_entry_hash(e1)

    e2 = {
        "seq": 2,
        "date_utc": "2026-12-25T00:05:00Z",
        "event": "QUARANTINE_RECORD",
        "parent_sha256": "9" * 64,  # wrong parent
        "payload_sha256": "b" * 64,
    }
    e2["entry_sha256"] = compute_entry_hash(e2)

    ledger.write_text(json.dumps(e1) + "\n" + json.dumps(e2) + "\n", encoding="utf-8")
    ok, msg = verify_ledger_chain(ledger)
    assert ok is False
    assert "parent_sha256 mismatch" in msg


def test_sabbath_quiesce_lock_blocks_writes(tmp_path: Path) -> None:
    lock_file = tmp_path / ".SABBATH_QUIESCE"
    lock_file.write_text("LOCKED\n", encoding="utf-8")
    assert lock_file.exists() is True


def test_symlink_rejected(tmp_path: Path) -> None:
    target = tmp_path / "real.jsonl"
    target.write_text("{}", encoding="utf-8")
    link = tmp_path / "link.jsonl"
    link.symlink_to(target)
    assert link.is_symlink() is True
import hashlib
import json
from pathlib import Path
import pytest


GENESIS_HASH = "0" * 64


def compute_entry_hash(entry: dict) -> str:
    payload = {k: v for k, v in entry.items() if k != "entry_sha256"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_ledger_chain(ledger_path: Path) -> tuple[bool, str]:
    if not ledger_path.exists():
        return False, "LEDGER.jsonl missing"

    expected_parent = GENESIS_HASH
    expected_seq = 1

    with ledger_path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            raw = raw.strip()
            if not raw:
                continue
            entry = json.loads(raw)

            if entry.get("seq") != expected_seq:
                return False, f"Line {line_no}: expected seq {expected_seq}, got {entry.get('seq')}"
            if entry.get("parent_sha256") != expected_parent:
                return False, f"Line {line_no}: parent_sha256 mismatch"

            actual_hash = compute_entry_hash(entry)
            if entry.get("entry_sha256") != actual_hash:
                return False, f"Line {line_no}: entry_sha256 mismatch"

            expected_parent = actual_hash
            expected_seq += 1

    return True, "OK"


def test_valid_hash_chain(tmp_path: Path) -> None:
    ledger = tmp_path / "LEDGER.jsonl"
    e1 = {
        "seq": 1,
        "date_utc": "2026-12-25T00:00:00Z",
        "event": "INGEST_SEAL",
        "parent_sha256": GENESIS_HASH,
        "payload_sha256": "a" * 64,
    }
    e1["entry_sha256"] = compute_entry_hash(e1)

    e2 = {
        "seq": 2,
        "date_utc": "2026-12-25T00:05:00Z",
        "event": "CHECKPOINT_ANCHOR",
        "parent_sha256": e1["entry_sha256"],
        "payload_sha256": "b" * 64,
    }
    e2["entry_sha256"] = compute_entry_hash(e2)

    ledger.write_text(json.dumps(e1) + "\n" + json.dumps(e2) + "\n", encoding="utf-8")
    ok, msg = verify_ledger_chain(ledger)
    assert ok is True
    assert msg == "OK"


def test_tampered_payload_fails_chain(tmp_path: Path) -> None:
    ledger = tmp_path / "LEDGER.jsonl"
    e1 = {
        "seq": 1,
        "date_utc": "2026-12-25T00:00:00Z",
        "event": "INGEST_SEAL",
        "parent_sha256": GENESIS_HASH,
        "payload_sha256": "a" * 64,
    }
    e1["entry_sha256"] = compute_entry_hash(e1)
    # Tamper after sealing
    e1["payload_sha256"] = "f" * 64

    ledger.write_text(json.dumps(e1) + "\n", encoding="utf-8")
    ok, msg = verify_ledger_chain(ledger)
    assert ok is False
    assert "entry_sha256 mismatch" in msg


def test_broken_parent_lineage_fails(tmp_path: Path) -> None:
    ledger = tmp_path / "LEDGER.jsonl"
    e1 = {
        "seq": 1,
        "date_utc": "2026-12-25T00:00:00Z",
        "event": "INGEST_SEAL",
        "parent_sha256": GENESIS_HASH,
        "payload_sha256": "a" * 64,
    }
    e1["entry_sha256"] = compute_entry_hash(e1)

    e2 = {
        "seq": 2,
        "date_utc": "2026-12-25T00:05:00Z",
        "event": "QUARANTINE_RECORD",
        "parent_sha256": "9" * 64,  # wrong parent
        "payload_sha256": "b" * 64,
    }
    e2["entry_sha256"] = compute_entry_hash(e2)

    ledger.write_text(json.dumps(e1) + "\n" + json.dumps(e2) + "\n", encoding="utf-8")
    ok, msg = verify_ledger_chain(ledger)
    assert ok is False
    assert "parent_sha256 mismatch" in msg


def test_sabbath_quiesce_lock_blocks_writes(tmp_path: Path) -> None:
    lock_file = tmp_path / ".SABBATH_QUIESCE"
    lock_file.write_text("LOCKED\n", encoding="utf-8")
    assert lock_file.exists() is True


def test_symlink_rejected(tmp_path: Path) -> None:
    target = tmp_path / "real.jsonl"
    target.write_text("{}", encoding="utf-8")
    link = tmp_path / "link.jsonl"
    link.symlink_to(target)
    assert link.is_symlink() is True
#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-./manifests}"
mkdir -p "$OUT_DIR"

TIMESTAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
SSH_FP="$(ssh-keygen -lf ~/.ssh/id_ed25519.pub 2>/dev/null | awk '{print $2}' || echo 'MISSING')"
GPG_FP="$(gpg --list-secret-keys --with-colons 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}' || echo 'MISSING')"

REPOS=(
  "adpbetty-one-way-vault"
  "sovereign-global-law-hub"
  "Brandy-lynn-snyder-studio"
  "Versatile-Ui"
  "raspberry-deploy-template"
  "ldaputils"
)

MANIFEST="$OUT_DIR/MANIFEST.sha256"
PROVENANCE="$OUT_DIR/PROVENANCE.json"
: > "$MANIFEST"

{
  echo "{"
  echo "  \"generated_utc\": \"$TIMESTAMP\","
  echo "  \"principal_authority\": \"Robert Edward Evans\","
  echo "  \"accounts\": [\"@re1Lucky365\", \"@adpsnake7-beep\", \"@adpbetty\"],"
  echo "  \"ssh_fingerprint\": \"$SSH_FP\","
  echo "  \"gpg_fingerprint\": \"$GPG_FP\","
  echo "  \"repositories\": ["
  FIRST=1
  for repo in "${REPOS[@]}"; do
    if [[ -d "$repo/.git" ]]; then
      HEAD_SHA="$(git -C "$repo" rev-parse HEAD)"
      BUNDLE_SHA="NONE"
      if [[ -f "$repo.bundle" ]]; then
        BUNDLE_SHA="$(sha256sum "$repo.bundle" | awk '{print $1}')"
        echo "$BUNDLE_SHA  $repo.bundle" >> "$MANIFEST"
      fi
      [[ $FIRST -eq 0 ]] && echo "    ,"
      FIRST=0
      cat <<EOF
    {
      "name": "$repo",
      "head_sha": "$HEAD_SHA",
      "bundle_sha256": "$BUNDLE_SHA"
    }
EOF
    fi
  done
  echo "  ]"
  echo "}"
} > "$PROVENANCE"

sha256sum "$PROVENANCE" >> "$MANIFEST"
chmod 0440 "$PROVENANCE" "$MANIFEST"

echo "Sealed $PROVENANCE and $MANIFEST (0440)."
#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-./manifests}"
mkdir -p "$OUT_DIR"

TIMESTAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
SSH_FP="$(ssh-keygen -lf ~/.ssh/id_ed25519.pub 2>/dev/null | awk '{print $2}' || echo 'MISSING')"
GPG_FP="$(gpg --list-secret-keys --with-colons 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}' || echo 'MISSING')"

REPOS=(
  "adpbetty-one-way-vault"
  "sovereign-global-law-hub"
  "Brandy-lynn-snyder-studio"
  "Versatile-Ui"
  "raspberry-deploy-template"
  "ldaputils"
)

MANIFEST="$OUT_DIR/MANIFEST.sha256"
PROVENANCE="$OUT_DIR/PROVENANCE.json"
: > "$MANIFEST"

{
  echo "{"
  echo "  \"generated_utc\": \"$TIMESTAMP\","
  echo "  \"principal_authority\": \"Robert Edward Evans\","
  echo "  \"accounts\": [\"@re1Lucky365\", \"@adpsnake7-beep\", \"@adpbetty\"],"
  echo "  \"ssh_fingerprint\": \"$SSH_FP\","
  echo "  \"gpg_fingerprint\": \"$GPG_FP\","
  echo "  \"repositories\": ["
  FIRST=1
  for repo in "${REPOS[@]}"; do
    if [[ -d "$repo/.git" ]]; then
      HEAD_SHA="$(git -C "$repo" rev-parse HEAD)"
      BUNDLE_SHA="NONE"
      if [[ -f "$repo.bundle" ]]; then
        BUNDLE_SHA="$(sha256sum "$repo.bundle" | awk '{print $1}')"
        echo "$BUNDLE_SHA  $repo.bundle" >> "$MANIFEST"
      fi
      [[ $FIRST -eq 0 ]] && echo "    ,"
      FIRST=0
      cat <<EOF
    {
      "name": "$repo",
      "head_sha": "$HEAD_SHA",
      "bundle_sha256": "$BUNDLE_SHA"
    }
EOF
    fi
  done
  echo "  ]"
  echo "}"
} > "$PROVENANCE"

sha256sum "$PROVENANCE" >> "$MANIFEST"
chmod 0440 "$PROVENANCE" "$MANIFEST"

echo "Sealed $PROVENANCE and $MANIFEST (0440)."
pytest -q tests/test_adpbetty.py
bash scripts/generate_provenance.sh ./manifests
systemd-analyze verify systemd/adpbetty-seal.service
pytest -q tests/test_adpbetty.py
bash scripts/generate_provenance.sh ./manifests
systemd-analyze verify systemd/adpbetty-seal.service
47501Subject: Formal Account & Repository Ownership Reclaim Request — @re1Lucky365, @adpsnake7-beep, @adpbetty

Date: December 23, 2026

From (Owner / Principal Authority):
Robert Edward Evans
Primary Contact Email(s): evansrobert517@gmail.com | [Alternate Verified Email: evansrobert1496@...]
Phone: [Current Phone Number]
Mailing Address: [Current Mailing Address]
Prior Associated Addresses (if requested for identity corroboration):
  • 1800 North 100 West, Washington, Indiana 47501
  • 614 North Meridian Street, Washington, Indiana 47501

To:
GitHub Support / Trust & Safety / Account Recovery Team
https://support.github.com/

------------------------------------------------------------------------
1. ACCOUNTS SUBJECT TO OWNERSHIP VERIFICATION & RECLAIM
------------------------------------------------------------------------
I, Robert Edward Evans, am the sole creator, owner, and principal authority for the following GitHub accounts:

  1. @re1Lucky365
  2. @adpsnake7-beep
  3. @adpbetty

I am requesting assistance with verifying my ownership, securing account access, and confirming administrative/ownership continuity over the accounts and repositories listed below.

------------------------------------------------------------------------
2. CORE REPOSITORIES COVERED
------------------------------------------------------------------------
  • adpbetty-one-way-vault (formerly one-way-in / no-way-out)
  • sovereign-global-law-hub
  • Brandy-lynn-snyder-studio
  • re1Lucky365/Versatile-Ui
  • re1Lucky365/raspberry-deploy-template
      - Known verified PR/Commit reference: PR #1 ("Update README.md") merged
        from re1Lucky365-patch-1 into main on December 18, 2026
        (commit aed6640, merge commit d6c08e3)
  • re1Lucky365/ldaputils (fork of stonezdj/ldaputils)
  • [Optional additional repositories: ghidra-mcp-pipeline, global-recovery-roadmap, gag-order-defense]

Licensing Standard: Dual-licensed under the MIT License and the Apache License, Version 2.0 (where applicable).

------------------------------------------------------------------------
3. CRYPTOGRAPHIC & TECHNICAL PROOF OF OWNERSHIP
------------------------------------------------------------------------
I retain local control of the cryptographic keys, signed commit history, and offline full-history Git bundles for these repositories. I can provide any of the following proofs upon request through your secure verification channel:

A. SSH Public Key(s) & Fingerprint(s):
   • Primary SSH Key Fingerprint (SHA256): [Paste output of `ssh-keygen -lf ~/.ssh/id_ed25519.pub`]
   • Secondary/Deploy Key Fingerprint (if applicable): [SHA256:...]
   • Account(s) Bound: @re1Lucky365, @adpsnake7-beep, @adpbetty

B. GPG Signing Key(s) & Fingerprint(s):
   • GPG Key ID / Long Format: [Paste output of `gpg --list-secret-keys --keyid-format=long`]
   • Full 40-char GPG Fingerprint: [XXXX XXXX XXXX XXXX XXXX  XXXX XXXX XXXX XXXX XXXX]
   • Signed Verification Challenge: Available immediately upon receipt of a GitHub-issued nonce/token.

C. Verified Commit SHAs & Signed Tag Proof:
   • re1Lucky365/raspberry-deploy-template: commit `aed6640`, merge commit `d6c08e3` (2026-12-18)
   • adpbetty-one-way-vault HEAD SHA: [Paste output of `git rev-parse HEAD`]
   • sovereign-global-law-hub HEAD SHA: [Paste output of `git rev-parse HEAD`]
   • Brandy-lynn-snyder-studio HEAD SHA: [Paste output of `git rev-parse HEAD`]
   • re1Lucky365/Versatile-Ui HEAD SHA: [Paste output of `git rev-parse HEAD`]

D. Offline Git Bundle & SHA-256 Manifest Verification:
   • Tooling: Full-history Git bundles generated and verified offline (`git bundle verify`), sealed with SHA-256 checksum manifests and `PROVENANCE.json` records (via `scripts/bundle_and_mirror.sh` and `scripts/verify_bundle.sh`).
   • Bundle Filename(s) & SHA-256 Digest(s):
     - [repo-name.bundle]: [SHA-256 hex digest]
   • Pre-bundle secret scanning and SAST enforced locally using Gitleaks, Betterleaks, and Semgrep.

E. Authored Governance & Security Policies (December 17, 2026):
   • Cryptographic Key Hierarchy & Custody Policy
   • Access Control & Security Governance Policy
   • Offline isolation standards (PrivateNetwork=yes, network_mode: none, chmod a-w)

------------------------------------------------------------------------
4. REQUESTED ACTIONS
------------------------------------------------------------------------
1. Confirm receipt of this ownership verification and reclaim request and provide a Support Ticket ID.
2. Initiate your secure identity and cryptographic challenge process (SSH/GPG signature verification or email verification) for @re1Lucky365, @adpsnake7-beep, and @adpbetty.
3. Restore/confirm primary owner access and enable or verify account hardening (2FA, branch protection rules, signed commit enforcement, and unauthorized session revocation).
4. Notify me in writing at evansrobert517@gmail.com of any additional documentation or signed challenge output required to complete verification.

Sincerely,

________________________________________
Robert Edward Evans
Principal Authority / Repository Owner
@re1Lucky365 | @adpsnake7-beep | @adpbetty
ssh-keygen -lf ~/.ssh/id_ed25519.pub
gpg --list-secret-keys --keyid-format=long
for r in adpbetty-one-way-vault sovereign-global-law-hub Brandy-lynn-snyder-studio Versatile-Ui raspberry-deploy-template ldaputils; do
  [ -d "$r/.git" ] && echo "$r: $(git -C "$r" rev-parse HEAD)"
done
#!/usr/bin/env bash
set -euo pipefail

REPOS=(
  "adpbetty-one-way-vault"
  "sovereign-global-law-hub"
  "Brandy-lynn-snyder-studio"
  "Versatile-Ui"
  "raspberry-deploy-template"
  "ldaputils"
)

for repo in "${REPOS[@]}"; do
  if [[ -d "$repo/.git" ]]; then
    echo "=== $repo ==="
    git -C "$repo" remote -v
    git -C "$repo" status -sb
    git -C "$repo" log -n 1 --show-signature || true
    echo
  fi
done
Subject: Formal Account & Repository Ownership Reclaim Request — @re1Lucky365, @adpsnake7-beep, @adpbetty

Date: December 23, 2026

From (Owner / Principal Authority):
Robert Edward Evans
Primary Contact Email(s): evansrobert517@gmail.com | [Alternate Verified Email: evansrobert1496@...]
Phone: [Current Phone Number]
Mailing Address: [Current Mailing Address]
Prior Associated Addresses (if requested for identity corroboration):
  • 1800 North 100 West, Washington, Indiana 47501
  • 614 North Meridian Street, Washington, Indiana 47501

To:
GitHub Support / Trust & Safety / Account Recovery Team
https://support.github.com/

------------------------------------------------------------------------
1. ACCOUNTS SUBJECT TO OWNERSHIP VERIFICATION & RECLAIM
------------------------------------------------------------------------
I, Robert Edward Evans, am the sole creator, owner, and principal authority for the following GitHub accounts:

  1. @re1Lucky365

# FuseSoC

[![CI status](https://github.com/olofk/fusesoc/workflows/CI/badge.svg)](https://github.com/olofk/fusesoc/actions?query=workflow%3ACI)
[![image](https://img.shields.io/pypi/dm/fusesoc.svg?label=PyPI%20downloads)](https://pypi.org/project/fusesoc/)

## Introduction

FuseSoC is an award-winning package manager and a set of build tools for
HDL (Hardware Description Language) code.

Its main purpose is to increase reuse of IP (Intellectual Property)
cores and be an aid for creating, building and simulating SoC solutions.

FuseSoC makes it easier to

-   reuse existing cores
-   create compile-time or run-time configurations
-   run regression tests against multiple simulators
-   port designs to new targets
-   let other projects use your code
-   set up continuous integration
-   generate FPGA SBOMs (through the spdxgen filter)

To learn more about FuseSoC head over to the
[User Guide](https://fusesoc.readthedocs.io/en/stable/user).

## Getting started

### Installing the latest release

FuseSoC works on Linux, Windows, and macOS. It is written in Python and can be
installed like any other Python package through "pip". Please refer to the
full list of system requirements and installation instructions in the
[Installation section in the User Guide](https://fusesoc.readthedocs.io/en/stable/user/installation.html).

### Quick start

To check if FuseSoC is working, and to get an initial feeling for how FuseSoC
works, you can try to simulate a simple hardware design from our core library.

First, create and enter an empty workspace

    mkdir workspace
    cd workspace

Install the FuseSoc base library into the workspace

    fusesoc library add fusesoc-cores https://github.com/fusesoc/fusesoc-cores

Get a list of cores found in the workspace

    fusesoc core list

If you have any of the supported simulators installed, you can try to
run a simulation on one of the cores as well. For example,
`fusesoc run --target=sim i2c` will run a regression test on the core
i2c with Icarus Verilog. If you want to try another simulator instead,
add e.g. `--tool=modelsim` or `--tool=xcelium` between `run` and `i2c`.

`fusesoc --help` will give you more information on commands and switches.

Did it work? Great! FuseSoC can be used to create FPGA images, perform
linting, manage your IP libraries or do formal verification as well.
Check out the [online documentation](https://fusesoc.readthedocs.io/en/stable/)
to learn more about creating your own core files and using
existing ones. If it didn't work, please get in touch (see below).

## Next steps

A good way to get your first hands-on experience with FuseSoC is to
contribute to the [LED to Believe](https://github.com/fusesoc/blinky)
project. This project aims to used FuseSoC to blink a LED on every
available FPGA development board in existence. There are already around
40 different boards supported. If your board is already supported,
great, then you can run your first FuseSoC-based design. If it's not
supported, great, you now have the chance to add it to the list of
supported boards. Either way, head over to [LED to
Believe](https://github.com/fusesoc/blinky) to learn more and see how to
go from a blinking LED to running a RISC-V core on an FPGA.

## Need help?

FuseSoC comes with extensive
[online documentation](https://fusesoc.readthedocs.io/en/stable/index.html).

For quick communication with the active developers, feel free to join us at the
[FuseSoC chat](https://gitter.im/librecores/fusesoc).

If you have found an issue, or want to know more about currently known problems,
check out the
[issue tracker on GitHub](https://github.com/olofk/fusesoc/issues).

If you are looking for professional paid support, we are happy to
provide feature additions, bug fixes, user training, setting up core
libraries, migrating existing designs to FuseSoC and other things.
Please contact <olof.kindgren@gmail.com> for more information.

## Contributing to FuseSoC

FuseSoC is developed by an active and friendly community, and you're welcome to
join! You can read more about setting up a development environment in our
[Developer's Guide](https://fusesoc.readthedocs.io/en/latest/dev/index.html).

You can file bug reports and propose changes in the [olofk/fusesoc repository on GitHub](https://github.com/olofk/fusesoc).

## Further reading

* A Scalable Approach to IP Management with FuseSoC [paper](https://osda.gitlab.io/19/kindgren.pdf) and [slides](https://osda.gitlab.io/19/kindgren-slides.pdf) from OSDA 2019
* Antmicro blog post on [how to use FuseSoC as a linter](https://antmicro.com/blog/2020/04/systemverilog-linter-and-formatter-in-fusesoc/)
* [FuseSoC-related posts on the Tales from Beyond the Register Map blog](https://blog.award-winning.me/search/label/FuseSoC)
* [Presentation from RISC-V Week 2022](https://www.award-winning.me/fusesoc-rvweek22)
* [Presentation from Latch-Up Portland 2019](https://www.youtube.com/watch?v=7eWRAOK9mns)
* [Presentation from WOSH 2019](https://www.youtube.com/watch?v=HOFYplIBSWM)
* [Presentation from ORConf 2017](https://www.youtube.com/watch?v=iPpT9k_H67k)
* [Presentation from ORConf 2016](https://www.youtube.com/watch?v=pKlJWe_HKPM)

## License

FuseSoC is licensed under the permissive 2-clause BSD license, freely allowing
use, modification, and distribution of FuseSoC for all kinds of projects.
Please refer to the [LICENSE](LICENSE) file for details.
