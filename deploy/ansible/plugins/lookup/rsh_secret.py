# -*- coding: utf-8 -*-
"""rsh_secret — read a secret by reference, never from the repository.

Every secret the roles need (keys, credentials, certificates' private keys) is
named by a reference such as ``hosts/farm-01/nats-writer``. This lookup
resolves the reference at run time on the controller:

* ``RSH_SECRET_BACKEND=vault`` (production, on the bastion): KV v2 read from a
  Vault/OpenBao-compatible store. ``VAULT_ADDR`` and a short-lived
  ``VAULT_TOKEN`` (from an OIDC login with MFA) come from the environment;
  ``RSH_SECRET_MOUNT`` (default ``rsh``) is the KV mount and the value is the
  ``value`` field of the secret.
* ``RSH_SECRET_BACKEND=file`` (tests only): ``$RSH_SECRET_DIR/<ref>``. The
  test harness writes throw-away values to a temporary directory.

Anything else fails. Tasks that use the result set ``no_log: true``.
"""

from __future__ import annotations

DOCUMENTATION = r"""
name: rsh_secret
short_description: Resolve an RSHoney secret reference
description:
  - Returns the secret named by each term, from the store selected by RSH_SECRET_BACKEND.
options:
  _terms:
    description: Secret references (path-like, no "..").
    required: true
"""

RETURN = r"""
_raw:
  description: The secret values, in order.
  type: list
  elements: str
"""

import json
import os
import re
import urllib.error
import urllib.request

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase

_REF = re.compile(r"^[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*$")


class LookupModule(LookupBase):
    def run(self, terms, variables=None, **kwargs):
        backend = os.environ.get("RSH_SECRET_BACKEND", "")
        out = []
        for ref in terms:
            if not isinstance(ref, str) or not _REF.match(ref) or ".." in ref:
                raise AnsibleError(f"rsh_secret: invalid reference {ref!r}")
            if backend == "file":
                base = os.environ.get("RSH_SECRET_DIR")
                if not base:
                    raise AnsibleError("rsh_secret: RSH_SECRET_DIR is not set")
                path = os.path.join(base, ref)
                try:
                    with open(path, encoding="utf-8") as fh:
                        out.append(fh.read().rstrip("\n"))
                except OSError as e:
                    raise AnsibleError(f"rsh_secret: {ref}: {e.strerror}") from None
            elif backend == "vault":
                addr = os.environ.get("VAULT_ADDR", "")
                token = os.environ.get("VAULT_TOKEN", "")
                mount = os.environ.get("RSH_SECRET_MOUNT", "rsh")
                if not addr.startswith("https://") or not token:
                    raise AnsibleError("rsh_secret: VAULT_ADDR (https) and VAULT_TOKEN are required")
                req = urllib.request.Request(
                    f"{addr.rstrip('/')}/v1/{mount}/data/{ref}",
                    headers={"X-Vault-Token": token},
                )
                try:
                    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 - https enforced above
                        body = json.load(resp)
                except (urllib.error.URLError, ValueError) as e:
                    raise AnsibleError(f"rsh_secret: {ref}: {e}") from None
                value = ((body.get("data") or {}).get("data") or {}).get("value")
                if not isinstance(value, str):
                    raise AnsibleError(f"rsh_secret: {ref}: no string field 'value'")
                out.append(value)
            else:
                raise AnsibleError("rsh_secret: set RSH_SECRET_BACKEND to vault (production) or file (tests)")
        return out
