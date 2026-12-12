import { invalidArgument, malformed, unsupported } from "./errors.js";
import { textDecoder, textEncoder } from "./primitives.js";
export class VariantDictionary {
    items;
    constructor(items = []) {
        const output = [];
        const keys = new Set();
        for (const item of items) {
            if (item.key.length === 0 || keys.has(item.key)) {
                throw malformed("variant dictionary contains a duplicate or empty key");
            }
            keys.add(item.key);
            output.push(copyItem(item));
        }
        this.items = output;
    }
    get(key) {
        const item = this.items.find((candidate) => candidate.key === key);
        return item === undefined ? undefined : copyValue(item.value);
    }
    with(item) {
        return new VariantDictionary([
            ...this.items.filter((candidate) => candidate.key !== item.key),
            item,
        ]);
    }
    static read(data, maxValueBytes = 1024 * 1024) {
        if (data.length < 3 || data[0] !== 0 || data[1] !== 1) {
            throw malformed("invalid variant dictionary version");
        }
        const reader = new Reader(data, 2);
        const items = [];
        const keys = new Set();
        while (true) {
            const type = reader.byte();
            if (type === 0) {
                if (reader.offset !== data.length) {
                    throw malformed("data follows the variant dictionary terminator");
                }
                break;
            }
            const keyBytes = reader.value(maxValueBytes);
            let key;
            try {
                key = textDecoder.decode(keyBytes);
            }
            catch {
                throw malformed("variant dictionary key is not UTF-8");
            }
            if (key.length === 0 || keys.has(key)) {
                throw malformed("variant dictionary contains a duplicate or empty key");
            }
            keys.add(key);
            const value = reader.value(maxValueBytes);
            items.push({ key, value: decodeValue(type, value) });
        }
        return new VariantDictionary(items);
    }
    write() {
        const output = new Writer();
        output.raw(new Uint8Array([0, 1]));
        for (const item of this.items) {
            const encoded = encodeValue(item.value);
            output.byte(item.value.type);
            output.bytes(textEncoder.encode(item.key));
            output.bytes(encoded);
        }
        output.byte(0);
        return output.finish();
    }
}
class Reader {
    data;
    offset;
    constructor(data, offset) {
        this.data = data;
        this.offset = offset;
    }
    byte() {
        if (this.offset >= this.data.length) {
            throw malformed("truncated variant dictionary");
        }
        return this.data[this.offset++];
    }
    value(maximum) {
        if (this.offset + 4 > this.data.length) {
            throw malformed("truncated variant dictionary value");
        }
        const length = readInt32(this.data, this.offset);
        this.offset += 4;
        if (length < 0 || length > maximum || this.offset + length > this.data.length) {
            throw malformed("invalid variant dictionary value length");
        }
        const value = Uint8Array.from(this.data.subarray(this.offset, this.offset + length));
        this.offset += length;
        return value;
    }
}
class Writer {
    output = [];
    byte(value) {
        this.output.push(value);
    }
    raw(value) {
        for (const byte of value) {
            this.output.push(byte);
        }
    }
    bytes(value) {
        writeInt32(this.output, value.length);
        for (const byte of value) {
            this.output.push(byte);
        }
    }
    finish() {
        return new Uint8Array(this.output);
    }
}
function readInt32(data, offset) {
    let value = 0;
    for (let index = 3; index >= 0; index--) {
        value = value * 256 + data[offset + index];
    }
    return value | 0;
}
function writeInt32(output, value) {
    let remaining = value;
    for (let index = 0; index < 4; index++) {
        output.push(remaining & 255);
        remaining = Math.floor(remaining / 256);
    }
}
function decodeValue(type, data) {
    if (type === 0x04 && data.length === 4) {
        return { type, value: readUint32(data) };
    }
    if (type === 0x05 && data.length === 8) {
        return { type, value: readUint64(data) };
    }
    if (type === 0x08 && data.length === 1 && (data[0] === 0 || data[0] === 1)) {
        return { type, value: data[0] === 1 };
    }
    if (type === 0x0c && data.length === 4) {
        return { type, value: readInt32(data, 0) };
    }
    if (type === 0x0d && data.length === 8) {
        return {
            type,
            value: BigInt(readUint32(data.subarray(0, 4))) +
                (BigInt(readInt32(data, 4)) << 32n),
        };
    }
    if (type === 0x18) {
        try {
            return { type, value: textDecoder.decode(data) };
        }
        catch {
            throw malformed("variant string is not UTF-8");
        }
    }
    if (type === 0x42) {
        return { type, value: Uint8Array.from(data) };
    }
    if (type === 0x04 || type === 0x05 || type === 0x08 || type === 0x0c ||
        type === 0x0d ||
        type === 0x18) {
        throw malformed("variant value has the wrong length");
    }
    throw unsupported("unsupported variant dictionary value type");
}
function encodeValue(value) {
    if (value.type === 0x04) {
        const output = new Uint8Array(4);
        writeUint32(output, value.value);
        return output;
    }
    if (value.type === 0x05) {
        const output = new Uint8Array(8);
        writeUint64(output, value.value);
        return output;
    }
    if (value.type === 0x08) {
        return new Uint8Array([value.value ? 1 : 0]);
    }
    if (value.type === 0x0c) {
        const output = new Uint8Array(4);
        writeUint32(output, value.value >>> 0);
        return output;
    }
    if (value.type === 0x0d) {
        const output = new Uint8Array(8);
        writeInt64(output, value.value);
        return output;
    }
    if (value.type === 0x18) {
        return textEncoder.encode(value.value);
    }
    return Uint8Array.from(value.value);
}
function readUint32(data) {
    return (data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24)) >>> 0;
}
function readUint64(data) {
    let value = 0n;
    for (let index = 7; index >= 0; index--) {
        value = (value << 8n) | BigInt(data[index]);
    }
    return value;
}
function writeUint32(data, value) {
    if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
        throw invalidArgument("UInt32 variant is out of range");
    }
    for (let index = 0; index < 4; index++) {
        data[index] = (value >>> (index * 8)) & 255;
    }
}
function writeUint64(data, value) {
    if (value < 0n || value > 0xffffffffffffffffn) {
        throw invalidArgument("UInt64 variant is out of range");
    }
    let remaining = value;
    for (let index = 0; index < 8; index++) {
        data[index] = Number(remaining & 255n);
        remaining >>= 8n;
    }
}
function writeInt64(data, value) {
    if (value < -0x8000000000000000n || value > 0x7fffffffffffffffn) {
        throw invalidArgument("Int64 variant is out of range");
    }
    const unsigned = value < 0n ? value + 0x10000000000000000n : value;
    let remaining = unsigned;
    for (let index = 0; index < 8; index++) {
        data[index] = Number(remaining & 255n);
        remaining >>= 8n;
    }
}
function copyValue(value) {
    if (value.type === 0x42) {
        return { type: value.type, value: Uint8Array.from(value.value) };
    }
    return value;
}
function copyItem(item) {
    return { key: item.key, value: copyValue(item.value) };
}
