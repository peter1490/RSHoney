/** Types of `coverage.mjs` for its test. */
export declare const CONTRACT_PATH: string;
export declare const COVERAGE_PATH: string;
export declare const REASONS: Record<string, string>;
export declare function coverage(options?: { contractPath?: string }): Promise<{
    markdown: string;
    missing: string[];
    stale: string[];
    reached: number;
    total: number;
    pages: Map<string, Set<string>>;
}>;
