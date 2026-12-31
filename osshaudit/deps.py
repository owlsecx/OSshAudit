

#!/usr/bin/env python3
# ============================================================
#           OSshAudit — SSH Configuration & Exposure Auditor
#     sshd_config | Host Keys | authorized_keys | ssh_config
#       Banner Probe | Listening Sockets | Baseline | Diff
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  sshd_config parser — comments, quoting, Include
#          globs and drop-in directories (sshd_config.d),
#          first-value-wins semantics, Match block capture
#   [NEW]  Hardening evaluator — 40+ CIS / Mozilla-style
#          checks (root login, passwords, PAM, empty passwords,
#          ciphers, MACs, KEX, host-key algorithms, forwarding,
#          ClientAlive*, MaxAuthTries, LoginGraceTime, Banner,
#          LogLevel, AllowUsers/Groups, StrictModes, ...)
#   [NEW]  Weighted 0–100 score + A…F grade per category
#   [NEW]  Host key inventory — type, bits, SHA256 fingerprint
#          (ssh-keygen -l or native parser), permission checks
#   [NEW]  authorized_keys auditor — key types, RSA bit length,
#          comments, duplicates across users, options (from=,
#          command=, no-*), file/dir/home permission risks
#   [NEW]  Client config audit — ssh_config + ~/.ssh/config
#          (StrictHostKeyChecking, ForwardAgent, weak crypto)
#   [NEW]  Live banner probe — TCP connect + SSH identification
#          string only (no auth, no brute force), version risk
#   [NEW]  Listening socket check — ss / netstat / /proc/net
#   [NEW]  Baseline snapshots (JSON) + regression diff
#   [NEW]  Export TXT / Markdown / JSON / CSV, save chooser,
#          clipboard summary
#   [NEW]  Full CLI mode (--config, --keys, --auth-keys, ...)
#
#   OSshAudit is a defensive, read-only auditor. It never
#   attempts authentication and never modifies any file.
# ============================================================

from __future__ import annotations

import argparse
import base64
import csv
import glob
import hashlib
import io
import json
import os
try:
    import pwd  # POSIX only
except ImportError:  # pragma: no cover
    pwd = None  # type: ignore[assignment]
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import textwrap
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
