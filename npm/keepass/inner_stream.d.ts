export type InnerStreamId = 2 | 3;
export declare class InnerRandomStream {
    private disposed;
    private readonly cipher;
    readonly id: InnerStreamId;
    constructor(id: number, protectedStreamKey: Uint8Array);
    transform(data: Uint8Array): Uint8Array;
    dispose(): void;
    [Symbol.dispose](): void;
}
export declare function createInnerStream(id: number, key: Uint8Array): InnerRandomStream;
