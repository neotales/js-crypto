export interface ParsedXmlTime {
    seconds: number;
    encoding: "kdbx" | "rfc3339";
}
export declare function parseXmlTimestamp(value: string): ParsedXmlTime;
export declare function parseKdbxTimestamp(value: string): number;
export declare function toKeePassTimestamp(value: string): number;
export declare function parseRfc3339(value: string): number;
export declare function formatKdbxTimestamp(seconds: number): string;
export declare function formatRfc3339Timestamp(seconds: number): string;
export declare function unixToKdbxSeconds(seconds: number): number;
export declare function kdbxSecondsToUnix(seconds: number): number;
