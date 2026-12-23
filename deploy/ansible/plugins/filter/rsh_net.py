"""Filters about addresses, with the standard library only."""

import ipaddress
import re


def rsh_set_covers(ruleset, name, network):
    """Whether the set `name` of an nftables ruleset has an element that holds all of `network`.

    A generated zone ruleset lists covering blocks (a /22 for four /24 twin networks), so a
    network is rarely written out in it.
    """
    found = re.search(r"\bset\s+%s\s*\{[^{}]*elements\s*=\s*\{([^{}]*)\}" % re.escape(name), ruleset)
    if not found:
        return False
    wanted = ipaddress.ip_network(network)
    for element in filter(None, map(str.strip, found.group(1).split(","))):
        block = ipaddress.ip_network(element)
        if block.version == wanted.version and wanted.subnet_of(block):
            return True
    return False


class FilterModule:
    def filters(self):
        return {"rsh_set_covers": rsh_set_covers}
