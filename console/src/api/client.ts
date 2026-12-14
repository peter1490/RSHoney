/**
 * The console's API contract. Pages never call `fetch` directly: they use the query hooks in
 * `queries.ts`, which call an `ApiClient`. The mock (`mock/`) and the HTTP client (`http/`)
 * both implement this interface; `index.ts` picks one.
 */

import type {
  ActionResult,
  Actor,
  Alert,
  Artifact,
  CredentialAttempt,
  Decoy,
  GlobalSearchHit,
  Honeytoken,
  OverviewData,
  SavedSearch,
  SearchField,
  SessionAction,
  SessionDetail,
  SessionSearchParams,
  SessionSearchResult,
  TimeWindow,
  TokenTrip,
} from './types';

export interface ApiClient {
  /** Identifies the implementation in the environment badge ("mock" or "http"). */
  readonly kind: 'mock' | 'http';

  getOverview(window: TimeWindow): Promise<OverviewData>;

  /** Searchable fields of a dataset, for the query bar (`sessions` for now). */
  getSearchFields(dataset: 'sessions'): Promise<SearchField[]>;
  searchSessions(params: SessionSearchParams): Promise<SessionSearchResult>;
  getSession(id: string): Promise<SessionDetail>;
  /** Raw bytes from the object store, by SHA-256. */
  getObject(sha256: string): Promise<Uint8Array>;
  performSessionAction(sessionId: string, action: SessionAction): Promise<ActionResult>;

  listSavedSearches(scope: string): Promise<SavedSearch[]>;
  createSavedSearch(input: { scope: string; name: string; query: string }): Promise<SavedSearch>;
  deleteSavedSearch(id: string): Promise<void>;

  globalSearch(term: string): Promise<GlobalSearchHit[]>;

  listDecoys(): Promise<Decoy[]>;
  getDecoy(id: string): Promise<Decoy>;
  listActors(): Promise<Actor[]>;
  getActor(id: string): Promise<Actor>;
  listArtifacts(): Promise<Artifact[]>;
  getArtifact(sha256: string): Promise<Artifact>;
  listCredentialAttempts(window: TimeWindow): Promise<CredentialAttempt[]>;
  listAlerts(window: TimeWindow): Promise<Alert[]>;
  listHoneytokens(): Promise<Honeytoken[]>;
  listTokenTrips(window: TimeWindow): Promise<TokenTrip[]>;
}

/** Error thrown by API implementations; `status` mirrors HTTP semantics. */
export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}
