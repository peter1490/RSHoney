# Data packs: provenance and licence

Everything under `data/` was written for RSHoney and is covered by the crate's licence.

- **Names** (`countries/*.yaml`): lists of common given names and surnames of each country.
  Single common names are facts, not creative works, and the lists are short. They are not
  derived from a licensed dataset. Generated people combine a given name and a surname at
  random; a combination can coincide with a real person, which is why every generated name is
  checked against the operator's deny lists (their own staff, public figures).
- **Calendars and zones** (`countries/*.yaml`): public holidays and daylight-saving rules as
  published by each country. Substitute days for holidays falling on a weekend are not modelled.
- **Organisation name roots** (`sectors.yaml`): invented words. None is knowingly the name of a
  real organisation; generated names are still checked against the operator's deny lists.
- **Templates** (`lang/*.yaml`): original text.
- **Reserved names** (`reserved.yaml`): from RFC 2606, RFC 6761, RFC 6762 and RFC 8375.
- **File types** (`filetypes.yaml`): IANA media types and rough size magnitudes.

No pack contains product facts (versions, banners, default accounts, certificate habits of a
specific product): those come from the catalogue the caller supplies, per rule R1.

Operators replace any pack with `Packs::replace(PackKind::…, yaml)`.
