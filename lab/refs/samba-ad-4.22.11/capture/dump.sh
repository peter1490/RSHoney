#!/bin/sh
# Dumps every partition of the lab domain controller as an ordinary user (mlopez) sees it,
# over LDAPS, for gen_directory.py. Run by run.sh inside the "tools" container, with the
# output directory mounted at /out.
set -eu
export LDAPTLS_REQCERT=never
S=ldaps://nwt-dc01.northwind-trading.example
D=mlopez@northwind-trading.example
W=Welcome123
B=DC=northwind-trading,DC=example
# SD flags 7: owner, group and DACL (the SACL needs a privilege).
SDFLAGS='!1.2.840.113556.1.4.801=::MAMCAQc='
set -f

search() {
  ldapsearch -o ldif_wrap=no -LLL -H "$S" -D "$D" -w "$W" -E pr=500/noprompt "$@"
}

# The attribute order a client sees by default.
search -b "$B" -s sub '(objectClass=*)' > /out/plain-domain.ldif
search -b "CN=Configuration,$B" -s sub '(objectClass=*)' > /out/plain-config.ldif
search -b "CN=Schema,CN=Configuration,$B" -s sub '(objectClass=*)' > /out/plain-schema.ldif
search -b "DC=DomainDnsZones,$B" -s sub '(objectClass=*)' > /out/plain-domdns.ldif
search -b "DC=ForestDnsZones,$B" -s sub '(objectClass=*)' > /out/plain-fordns.ldif

# The computed attributes and security descriptors of the domain partition.
search -E "$SDFLAGS" -b "$B" -s sub '(objectClass=*)' \
  '*' createTimeStamp modifyTimeStamp structuralObjectClass subSchemaSubEntry \
  canonicalName tokenGroups msDS-User-Account-Control-Computed \
  msDS-UserPasswordExpiryTimeComputed msDS-KeyVersionNumber nTSecurityDescriptor \
  > /out/full-domain.ldif

# What an administrator reads, for the entries the ordinary user can only list, and the
# Deleted Objects containers, which the show-deleted control makes visible.
asadmin() {
  ldapsearch -o ldif_wrap=no -LLL -H "$S" -D "Administrator@northwind-trading.example" \
    -w 'LabAdmin-2026!' -E pr=500/noprompt "$@"
}
asadmin -b "$B" -s sub '(objectClass=*)' > /out/admin-domain.ldif
asadmin -b "CN=Configuration,$B" -s sub '(objectClass=*)' > /out/admin-config.ldif
asadmin -b "DC=DomainDnsZones,$B" -s sub '(objectClass=*)' > /out/admin-domdns.ldif
asadmin -b "DC=ForestDnsZones,$B" -s sub '(objectClass=*)' > /out/admin-fordns.ldif
: > /out/admin-deleted.ldif
for nc in "$B" "CN=Configuration,$B" "DC=DomainDnsZones,$B" "DC=ForestDnsZones,$B"; do
  ldapsearch -o ldif_wrap=no -LLL -H "$S" -D "Administrator@northwind-trading.example" \
    -w 'LabAdmin-2026!' -E '!1.2.840.113556.1.4.417' -b "CN=Deleted Objects,$nc" -s base \
    '(objectClass=*)' >> /out/admin-deleted.ldif
done

# The security descriptors of the domain partition as an administrator reads them: all four
# parts, the SACL among them. The engine cuts them to what each request and reader may have.
asadmin -b "$B" -s sub '(objectClass=*)' nTSecurityDescriptor > /out/admin-sd.ldif

# The schema's aggregate object, which describes itself only on request.
search -b "CN=Aggregate,CN=Schema,CN=Configuration,$B" -s base '(objectClass=*)' \
  '*' attributeTypes objectClasses dITContentRules extendedAttributeInfo extendedClassInfo \
  > /out/aggregate.ldif
