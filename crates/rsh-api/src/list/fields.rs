//! Field catalogs: which fields a list endpoint can filter, sort and export on.

use std::collections::HashMap;

use schemars::JsonSchema;
use serde::Serialize;

use crate::macros::api_enum;

api_enum! {
    /// Type of a filterable field; decides which values and comparators a filter may use.
    pub enum FieldType {
        /// Exact value, case-insensitive; `*` wildcards allowed.
        Keyword => "keyword",
        /// Substring match, case-insensitive; `*` wildcards allowed.
        Text => "text",
        /// IP address: exact, CIDR (`10.0.0.0/8`) or wildcard (`10.0.*`).
        Ip => "ip",
        /// Number; comparators `>`, `>=`, `<`, `<=` allowed.
        Number => "number",
        /// RFC 3339 date-time or `YYYY-MM-DD`; comparators allowed.
        Date => "date",
        /// `true` or `false`.
        Boolean => "boolean",
    }
}

/// One field of a catalog, as published by `GET /api/v1/fields/{operation_id}`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FieldDef {
    /// Dotted field name used in `q` and `sort` (`source.ip`, `rshoney.attribution.vuln`).
    pub name: String,
    /// Field type.
    #[serde(rename = "type")]
    pub ty: FieldType,
    /// What the field holds.
    pub description: String,
    /// Closed set of values, when the field is an enumeration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
    /// Whether `sort` accepts the field.
    pub sortable: bool,
    /// Whether CSV exports carry the field as a column.
    pub exported: bool,
    /// JSON pointer into the resource (`*` iterates arrays); used by in-memory stores and
    /// exports. Not part of the contract.
    #[serde(skip)]
    #[schemars(skip)]
    pub pointer: String,
}

/// A field catalog.
#[derive(Clone, Debug)]
pub struct FieldSet {
    /// Fields, in catalog order.
    pub fields: Vec<FieldDef>,
    index: HashMap<String, usize>,
    /// Pointers searched by bare words.
    pub free_text: Vec<String>,
    /// Pointer to the row identifier (sort tie-break, cursor).
    pub id_pointer: String,
    /// Index of the field `from` and `to` apply to.
    pub time_field: Option<usize>,
}

impl FieldSet {
    /// Starts a catalog whose rows are identified by the string at `id_pointer`.
    pub fn builder(id_pointer: &str) -> FieldSetBuilder {
        FieldSetBuilder {
            set: FieldSet {
                fields: Vec::new(),
                index: HashMap::new(),
                free_text: Vec::new(),
                id_pointer: id_pointer.to_owned(),
                time_field: None,
            },
        }
    }

    /// The field called `name`.
    pub fn get(&self, name: &str) -> Option<(usize, &FieldDef)> {
        self.index
            .get(name)
            .and_then(|i| self.fields.get(*i).map(|f| (*i, f)))
    }

    /// The field at `index`.
    pub fn at(&self, index: usize) -> Option<&FieldDef> {
        self.fields.get(index)
    }

    /// Fields carried by CSV exports.
    pub fn exported(&self) -> impl Iterator<Item = &FieldDef> {
        self.fields.iter().filter(|f| f.exported)
    }
}

/// Builds a [`FieldSet`].
pub struct FieldSetBuilder {
    set: FieldSet,
}

impl FieldSetBuilder {
    /// Adds a field.
    pub fn field(mut self, name: &str, ty: FieldType, pointer: &str, description: &str) -> Self {
        let i = self.set.fields.len();
        self.set.index.insert(name.to_owned(), i);
        self.set.fields.push(FieldDef {
            name: name.to_owned(),
            ty,
            description: description.to_owned(),
            values: None,
            sortable: false,
            exported: true,
            pointer: pointer.to_owned(),
        });
        self
    }

    /// Adds a keyword field.
    pub fn keyword(self, name: &str, pointer: &str, description: &str) -> Self {
        self.field(name, FieldType::Keyword, pointer, description)
    }

    /// Adds a text field.
    pub fn text(self, name: &str, pointer: &str, description: &str) -> Self {
        self.field(name, FieldType::Text, pointer, description)
    }

    /// Adds an IP field.
    pub fn ip(self, name: &str, pointer: &str, description: &str) -> Self {
        self.field(name, FieldType::Ip, pointer, description)
    }

    /// Adds a number field.
    pub fn number(self, name: &str, pointer: &str, description: &str) -> Self {
        self.field(name, FieldType::Number, pointer, description)
    }

    /// Adds a date field.
    pub fn date(self, name: &str, pointer: &str, description: &str) -> Self {
        self.field(name, FieldType::Date, pointer, description)
    }

    /// Adds a boolean field.
    pub fn boolean(self, name: &str, pointer: &str, description: &str) -> Self {
        self.field(name, FieldType::Boolean, pointer, description)
    }

    /// Adds a keyword field restricted to `values`.
    pub fn enumeration(
        self,
        name: &str,
        pointer: &str,
        description: &str,
        values: impl IntoIterator<Item = &'static str>,
    ) -> Self {
        let mut b = self.keyword(name, pointer, description);
        if let Some(f) = b.set.fields.last_mut() {
            f.values = Some(values.into_iter().map(str::to_owned).collect());
        }
        b
    }

    /// Makes the last field sortable.
    pub fn sortable(mut self) -> Self {
        if let Some(f) = self.set.fields.last_mut() {
            f.sortable = true;
        }
        self
    }

    /// Leaves the last field out of CSV exports.
    pub fn not_exported(mut self) -> Self {
        if let Some(f) = self.set.fields.last_mut() {
            f.exported = false;
        }
        self
    }

    /// Makes the last field the one `from` and `to` apply to (it must be a date).
    pub fn time(mut self) -> Self {
        let last = self.set.fields.len().checked_sub(1);
        self.set.time_field = last;
        self
    }

    /// Adds a pointer searched by bare words.
    pub fn free_text(mut self, pointer: &str) -> Self {
        self.set.free_text.push(pointer.to_owned());
        self
    }

    /// Finishes.
    pub fn build(self) -> FieldSet {
        self.set
    }
}

/// Lists the wire values of a closed vocabulary (for [`FieldSetBuilder::enumeration`]).
#[macro_export]
#[doc(hidden)]
macro_rules! enum_values {
    ($t:ty) => {
        <$t>::ALL.iter().map(|v| v.as_str())
    };
}
