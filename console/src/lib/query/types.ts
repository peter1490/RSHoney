/** Field-value query language shared by every search box in the console (syntax in CONTRIBUTING.md). */

export type FieldType = 'keyword' | 'text' | 'ip' | 'number' | 'date' | 'boolean';

/** A searchable field, as described by the backend (field catalog endpoint). */
export interface FieldDescriptor {
  /** Dotted field name, e.g. `source.ip` or `rshoney.attribution.vuln`. */
  name: string;
  type: FieldType;
  description: string;
  /** Closed set of values, when the field is an enumeration. */
  values?: readonly string[];
  /** Example value shown in help. */
  example?: string;
}

export type Comparator = '=' | '>' | '>=' | '<' | '<=';

export type QueryNode =
  | { type: 'and'; children: QueryNode[] }
  | { type: 'or'; children: QueryNode[] }
  | { type: 'not'; child: QueryNode }
  | {
      type: 'term';
      field: string | null;
      op: Comparator;
      value: string;
      quoted: boolean;
      start: number;
      end: number;
    };

export interface QueryError {
  message: string;
  start: number;
  end: number;
  /** Warnings do not prevent running the query. */
  severity: 'error' | 'warning';
}

export interface ParsedQuery {
  ast: QueryNode | null;
  errors: QueryError[];
}
