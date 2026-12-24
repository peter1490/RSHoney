#!/usr/bin/env python3
"""Builds the directory descriptor of the captured Samba AD persona from the LDIF dumps of
capture/dump.sh.

usage: python3 -I gen_directory.py DUMPS_DIR OUT.yaml

What the output holds:
  * the schema, one attribute type per attributeSchema object of the schema partition
    (syntax, single/multi valued, index flag, text forms, the objectCategory short forms);
  * every entry of the five partitions, in the order the reference returned them in (which
    is the order of its database), as LDIF, the attributes in the order it returned them;
  * for the domain partition, the computed attributes (returned on request only) and the
    nTSecurityDescriptor as an administrator reads it (all four parts; cut with SD flags 7
    it is byte for byte what an ordinary user read, which is checked);
  * an entry of which the ordinary user reads no attribute (it is listed with its DN only)
    holds the attributes an administrator reads, and the marker attribute labUnreadableEntry
    by which the persona hides them from everyone but privileged principals; the
    CN=Deleted Objects containers (listed only with the show-deleted control) are added so;
  * the descendants of CN=DisplaySpecifiers are left out (they are language tables).

Only the standard library is used. The dumps are untrusted text: they are parsed, never run.
"""
import base64
import json
import sys

DOMAIN = "DC=northwind-trading,DC=example"
NAMING_CONTEXTS = [
    DOMAIN,
    "CN=Configuration," + DOMAIN,
    "CN=Schema,CN=Configuration," + DOMAIN,
    "DC=DomainDnsZones," + DOMAIN,
    "DC=ForestDnsZones," + DOMAIN,
]
PARTITIONS = ["domain", "config", "schema", "domdns", "fordns"]

# Computed by the server and returned on request: the position each takes in an entry.
AFTER = {"whencreated": "createTimeStamp", "whenchanged": "modifyTimeStamp"}
BEFORE = {"objectclass": "structuralObjectClass"}
APPENDED = [
    "subSchemaSubEntry",
    "canonicalName",
    "tokenGroups",
    "msDS-User-Account-Control-Computed",
    "msDS-UserPasswordExpiryTimeComputed",
    "msDS-KeyVersionNumber",
]
COMPUTED = list(AFTER.values()) + list(BEFORE.values()) + APPENDED
SD = "nTSecurityDescriptor"
# Marks an entry an ordinary user reads nothing of (persona: access.bare_entry_attribute).
MARKER = "labUnreadableEntry"
# Never served.
DROPPED = {"replpropertymetadata"}
AGGREGATE = [
    "attributeTypes",
    "objectClasses",
    "dITContentRules",
    "extendedAttributeInfo",
    "extendedClassInfo",
]

# attributeSyntax -> the engine's matching syntax.
SYNTAX = {
    "2.5.5.1": "dn",
    "2.5.5.2": "case_ignore",
    "2.5.5.3": "case_exact",
    "2.5.5.4": "case_ignore",
    "2.5.5.5": "case_ignore",
    "2.5.5.6": "numeric",
    "2.5.5.7": "case_ignore",
    "2.5.5.8": "boolean",
    "2.5.5.9": "integer",
    "2.5.5.10": "octet",
    "2.5.5.11": "generalized_time",
    "2.5.5.12": "case_ignore",
    "2.5.5.13": "case_ignore",
    "2.5.5.14": "case_ignore",
    "2.5.5.15": "octet",
    "2.5.5.16": "integer",
    "2.5.5.17": "octet",
}
PASSWORDS = {"unicodePwd": "utf16le_quoted", "userPassword": "plain"}


def records(path):
    """The records of an LDIF file as lists of lines (folds joined, comments dropped)."""
    out, cur = [], []
    with open(path, encoding="utf-8", errors="strict") as f:
        for line in f:
            line = line.rstrip("\n").rstrip("\r")
            if not line:
                if cur:
                    out.append(cur)
                    cur = []
                continue
            if line.startswith("#") or line.startswith("version:"):
                continue
            if line.startswith(" ") and cur:
                cur[-1] += line[1:]
            else:
                cur.append(line)
    if cur:
        out.append(cur)
    return [r for r in out if r[0].lower().startswith("dn:")]


def split(line):
    """(name, value bytes) of one attribute line."""
    name, rest = line.split(":", 1)
    if rest.startswith(":"):
        return name, base64.b64decode(rest[1:].strip())
    return name, rest.lstrip(" ").encode()


def dn_of(record):
    return split(record[0])[1].decode()


def by_name(record):
    """lower-cased name -> the lines of the attribute."""
    out = {}
    for line in record[1:]:
        out.setdefault(line.split(":", 1)[0].lower(), []).append(line)
    return out


def text(record, name):
    return [split(l)[1].decode() for l in by_name(record).get(name.lower(), [])]


def nc_of(dn):
    """The partition that holds `dn`."""
    found = max(
        (nc for nc in NAMING_CONTEXTS if dn.endswith("," + nc)), key=len, default=""
    )
    return PARTITIONS[NAMING_CONTEXTS.index(found)] if found else None


def entry_lines(plain, full):
    """The lines of one entry: the plain view, the computed attributes of the full view."""
    computed = by_name(full) if full else {}
    out = [plain[0]]
    seen_names = []
    for line in plain[1:]:
        name = line.split(":", 1)[0].lower()
        if not seen_names or seen_names[-1] != name:
            seen_names.append(name)
    for name in seen_names:
        if name in DROPPED:
            continue
        lines = by_name(plain)[name]
        before = BEFORE.get(name)
        if before:
            out += computed.get(before.lower(), [])
        out += lines
        after = AFTER.get(name)
        if after:
            out += computed.get(after.lower(), [])
    for name in APPENDED:
        out += computed.get(name.lower(), [])
    out += computed.get(SD.lower(), [])
    return out


def cut_to_flags_7(sd):
    """A self-relative security descriptor without its SACL: owner, group and DACL."""
    control = int.from_bytes(sd[2:4], "little")
    kept, offsets, body = 0x8000, [0, 0, 0, 0], b""
    parts = [(0x0001, 4, False), (0x0002, 8, False), (None, 12, True), (0x150C, 16, True)]
    for i, (bits, field, is_acl) in enumerate(parts):
        if bits is None:
            continue
        kept |= control & bits
        at = int.from_bytes(sd[field : field + 4], "little")
        if at == 0:
            continue
        size = int.from_bytes(sd[at + 2 : at + 4], "little") if is_acl else 8 + 4 * sd[at + 1]
        offsets[i] = 20 + len(body)
        body += sd[at : at + size]
    head = bytes(sd[:2]) + kept.to_bytes(2, "little")
    return head + b"".join(o.to_bytes(4, "little") for o in offsets) + body


def with_admin_descriptor(lines, admin_record):
    """`lines` with the descriptor the administrator read in place of the user's."""
    found = by_name(admin_record).get(SD.lower(), [])
    if not found:
        return lines
    admin_value = split(found[0])[1]
    for i, line in enumerate(lines):
        if line.startswith(SD + ":"):
            if cut_to_flags_7(admin_value) != split(line)[1]:
                sys.exit(f"the two views of one descriptor differ: {lines[0]}")
            lines[i] = found[0]
            return lines
    if lines[-1] == f"{MARKER}: TRUE":
        lines.insert(len(lines) - 1, found[0])
    return lines


def schema(entries):
    attributes, categories, class_oids = [], {}, {}
    for r in entries:
        classes = [c.lower() for c in text(r, "objectClass")]
        if "classschema" in classes:
            category = text(r, "defaultObjectCategory")
            for name in text(r, "lDAPDisplayName"):
                if category:
                    categories[name] = category[0]
                for oid in text(r, "governsID"):
                    class_oids[oid] = name
    for r in entries:
        if "attributeschema" not in [c.lower() for c in text(r, "objectClass")]:
            continue
        name = text(r, "lDAPDisplayName")[0]
        syntax = text(r, "attributeSyntax")[0]
        flags = int((text(r, "searchFlags") or ["0"])[0])
        a = {"name": name, "oid": text(r, "attributeID")[0], "syntax": SYNTAX[syntax]}
        if text(r, "isSingleValued") == ["TRUE"]:
            a["single_valued"] = True
        if name in COMPUTED:
            a["operational"] = True
        if flags & 1:
            a["indexed"] = True
        if syntax == "2.5.5.17":
            a["text_form"] = "sid"
        if name == "objectGUID":
            a["text_form"] = "guid"
        if name == "objectCategory":
            a["value_aliases"] = dict(sorted(categories.items()))
        if name == "objectClass":
            # A class is matched by its OID too.
            a["value_aliases"] = dict(sorted(class_oids.items()))
        if name in PASSWORDS:
            a["password"] = PASSWORDS[name]
        attributes.append(a)
    ambiguous = [
        text(r, "lDAPDisplayName")[0]
        for r in entries
        if "attributeschema" in [c.lower() for c in text(r, "objectClass")]
        and int((text(r, "searchFlags") or ["0"])[0]) & 4
    ]
    return attributes, sorted(ambiguous, key=str.lower)


def main(dumps, out_path):
    plain = {p: records(f"{dumps}/plain-{p}.ldif") for p in PARTITIONS}
    full = {dn_of(r): r for r in records(f"{dumps}/full-domain.ldif")}
    aggregate = records(f"{dumps}/aggregate.ldif")[0]
    admin = {}
    for part in PARTITIONS:
        if part != "schema":
            admin.update({dn_of(r): r for r in records(f"{dumps}/admin-{part}.ldif")})
    deleted = records(f"{dumps}/admin-deleted.ldif")
    descriptors = {dn_of(r): r for r in records(f"{dumps}/admin-sd.ldif")}

    attributes, ambiguous = schema(plain["schema"])
    known = {a["name"].lower() for a in attributes}

    entries = []
    for part in PARTITIONS:
        for r in plain[part]:
            dn = dn_of(r)
            if dn.endswith("," + "CN=DisplaySpecifiers,CN=Configuration," + DOMAIN):
                continue
            if len(r) == 1 and dn in admin:
                lines = entry_lines(admin[dn], None) + [f"{MARKER}: TRUE"]
            else:
                lines = entry_lines(r, full.get(dn))
            if dn in descriptors:
                lines = with_admin_descriptor(lines, descriptors[dn])
            if dn == dn_of(aggregate):
                extra = by_name(aggregate)
                for name in AGGREGATE:
                    lines += extra.get(name.lower(), [])
            entries.append(lines)
        for r in deleted:
            if nc_of(dn_of(r)) == part:
                entries.append(entry_lines(r, None) + [f"{MARKER}: TRUE"])

    # Attribute types in use that no attributeSchema object describes.
    for lines in entries:
        for line in lines[1:]:
            name = line.split(":", 1)[0]
            if name.lower() in known:
                continue
            known.add(name.lower())
            a = {"name": name, "syntax": "case_ignore"}
            if name in COMPUTED or name in AGGREGATE:
                a["operational"] = True
            attributes.append(a)
    for a in attributes:
        if a["name"] in AGGREGATE:
            a["operational"] = True

    rules = [
        {"oid": "1.2.840.113556.1.4.803", "kind": "bit_and"},
        {"oid": "1.2.840.113556.1.4.804", "kind": "bit_or"},
        {"oid": "1.2.840.113556.1.4.1941", "kind": "in_chain"},
    ]
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(
            "# Directory of the captured Samba 4.22.11 AD DC persona. Generated by\n"
            "# lab/refs/samba-ad-4.22.11/capture/gen_directory.py from the dumps of\n"
            "# capture/dump.sh; see PROVENANCE.md. The domain, its accounts and every\n"
            "# name are fictional (lab/refs/samba-ad-4.22.11/seed.sh).\n"
        )
        f.write("naming_contexts:\n")
        for nc in NAMING_CONTEXTS:
            f.write(f"  - {json.dumps(nc)}\n")
        f.write("indexes: [objectClass, objectCategory, sAMAccountName, userPrincipalName, servicePrincipalName, cn, objectSid]\n")
        f.write("any_order: true\n")
        f.write(f"# Ambiguous name resolution covers: {', '.join(ambiguous)}\n")
        # ldb reads a DN only in its plain form (no space before "=", no "+" or ";").
        f.write("schema:\n  default_syntax: case_ignore\n  basic_dn_syntax: true\n  matching_rules:\n")
        for r in rules:
            f.write(f"    - {json.dumps(r)}\n")
        f.write("  attributes:\n")
        for a in attributes:
            f.write(f"    - {json.dumps(a, ensure_ascii=True)}\n")
        f.write("ldif: |\n")
        for lines in entries:
            for line in lines:
                f.write(f"  {line}\n")
            f.write("\n")
    print(f"{len(entries)} entries, {len(attributes)} attribute types", file=sys.stderr)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
