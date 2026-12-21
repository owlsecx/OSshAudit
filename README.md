<h1 align="center">🦉 OSshAudit</h1>

<p align="center"><b>SSH Configuration & Exposure Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OSshAudit is a defensive, read-only SSH configuration and exposure auditor that never attempts authentication and never modifies a file. It parses sshd_config (including Include globs and Match blocks), runs 40+ CIS/Mozilla-style hardening checks, inventories host keys and authorized_keys, and probes live SSH banners. Results are scored and graded per category, support baseline snapshots and regression diffs, and export to TXT, Markdown, JSON or CSV.

---

## ✨ Features

- sshd_config parser with Include globs, drop-in directories and first-value-wins semantics
- 40+ CIS/Mozilla-style hardening checks (root login, passwords, ciphers, MACs, KEX, forwarding, timeouts)
- Weighted 0-100 score with A..F grade per category
- Host-key inventory (type, bits, SHA256 fingerprint) and authorized_keys auditor (types, options, duplicates)
- Client-config audit plus a live banner probe (identification string only, no auth or brute force)
- Baseline snapshots with regression diff and TXT/MD/JSON/CSV export

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSshAudit.git
cd OSshAudit
pip install .          # installs the `OSshAudit` command
# or run it without installing:
python3 -m osshaudit
```

## 🚀 Usage

```bash
OSshAudit                                  # interactive menu
OSshAudit --config /etc/ssh/sshd_config --format md -o ssh.md
OSshAudit --all --fix
OSshAudit --banner 10.0.0.5 --port 22
OSshAudit --save-baseline base.json
OSshAudit --help

# without installing:
python3 -m osshaudit --help
```

## 🗂️ Project layout

A Python package (`osshaudit/`): `audit`, `authorized_keys`, `banner_probe`, `baseline`, `cli`, `client_config`, `config`, `constants`, `deps`, `entry_point`, `export`, `finding_model`, `host_keys`, `interactive`, `key_parser`, `knowledge`, `listeners`, `menu`, `render`, `sshd_eval`, `sshd_parser`, `ui`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
