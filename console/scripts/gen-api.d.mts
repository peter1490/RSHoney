/** Types of `gen-api.mjs` for the drift test. */
export declare const CONSOLE_ROOT: string;
export declare const SCHEMA_PATH: string;
export declare const OUT_DIR: string;
export declare const CONTRACT_ID: string;
export declare function generate(text: string): {
    digest: string;
    operationCount: number;
    files: Record<string, string>;
};
