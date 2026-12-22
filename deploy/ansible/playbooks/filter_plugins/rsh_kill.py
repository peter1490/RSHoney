"""Filters of playbooks/kill-switch.yml.

``rsh_kill_address`` reads one address or network of the request, ``rsh_kill_live``
reads what ``nft -j list table inet rsh_kill`` prints. Neither raises: a playbook
that stops on one bad value would stop nothing.
"""

from __future__ import annotations

import ipaddress
import json


def rsh_kill_address(value):
    """``value`` as an address or network nft takes, or "" when it is not one.

    A host name is not one (nft would resolve it), nor is everything (``/0``).
    """
    text = str(value).strip()
    if "%" in text:
        return ""
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return ""
    if network.prefixlen == 0:
        return ""
    if network.version == 6 and network.prefixlen >= 96:
        mapped = network.network_address.ipv4_mapped
        if mapped is not None:
            network = ipaddress.ip_network((mapped, network.prefixlen - 96))
    if network.prefixlen == network.max_prefixlen:
        return str(network.network_address)
    return str(network)


def rsh_kill_refused(values):
    """The values of a request that are not addresses, as text."""
    return [str(value) for value in values if not rsh_kill_address(value)]


def _element(element):
    """One element of an interval set, or None for a form not known."""
    if isinstance(element, str):
        return element
    if not isinstance(element, dict):
        return None
    if "elem" in element:
        return _element(element["elem"].get("val"))
    if "prefix" in element:
        return f"{element['prefix']['addr']}/{element['prefix']['len']}"
    if "range" in element:
        low, high = element["range"]
        if isinstance(low, str) and isinstance(high, str):
            return f"{low}-{high}"
    return None


def _drops_port(expressions, port):
    """Whether a rule drops UDP to ``port``."""
    drops = any(isinstance(e, dict) and "drop" in e for e in expressions)
    for expression in expressions:
        match = expression.get("match") if isinstance(expression, dict) else None
        if not isinstance(match, dict) or match.get("op") not in ("==", "in"):
            continue
        left = match.get("left")
        if not isinstance(left, dict):
            continue
        if left.get("payload") != {"protocol": "udp", "field": "dport"}:
            continue
        right = match.get("right")
        if right == port or (isinstance(right, dict) and port in right.get("set", [])):
            return drops
    return False


def rsh_kill_live(listing, hub_port):
    """The addresses in the two kill sets of a JSON listing and whether the hub port is
    dropped. ``complete`` is false when something could not be read: then nothing of the
    table may be replaced."""
    found = {"addresses": [], "hub_dropped": False, "complete": True}
    try:
        for item in json.loads(listing)["nftables"]:
            listed = item.get("set")
            if listed and listed.get("name") in ("addr4", "addr6"):
                for element in listed.get("elem", []):
                    address = _element(element)
                    if address is None:
                        found["complete"] = False
                    else:
                        found["addresses"].append(address)
            rule = item.get("rule")
            if rule and rule.get("chain") == "input":
                if _drops_port(rule.get("expr", []), int(hub_port)):
                    found["hub_dropped"] = True
    except (AttributeError, KeyError, TypeError, ValueError):
        found["complete"] = False
    return found


class FilterModule:
    def filters(self):
        return {
            "rsh_kill_address": rsh_kill_address,
            "rsh_kill_live": rsh_kill_live,
            "rsh_kill_refused": rsh_kill_refused,
        }
