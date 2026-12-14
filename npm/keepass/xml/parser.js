import { cancelled, malformed, resourceLimit, unsupported } from "../errors.js";
import { readBoundedStream } from "../compression.js";
import { DEFAULT_LIMITS } from "../limits.js";
import { XmlNode } from "./ast.js";
import { utf8Decode } from "../text.js";
const namePattern = /^[A-Za-z_][A-Za-z0-9_.-]*$/;
const whitespacePattern = /^[ \t\r\n]*$/;
/**
 * Reads a bounded UTF-8 stream and parses its XML document.
 *
 * @param source Byte stream containing UTF-8 XML.
 * @param options Parser limits, root requirement, and optional cancellation signal.
 * @returns The parsed XML document.
 * @throws {KeePassError} With kind `malformed` for invalid UTF-8 or XML, `unsupported`
 * for forbidden XML features, `resource_limit` for size or depth limits, or `cancelled`
 * when the signal is aborted.
 * @throws {TypeError} If the stream cannot be read, such as when it is locked.
 * @example
 * ```ts
 * import { importXml } from "@neotales/keepass";
 * const source = new Blob(['<KeePassFile><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID></Group></Root></KeePassFile>']).stream();
 * const database = await importXml(source);
 * ```
 */
export async function parseXmlStream(source, options = {}) {
    const limits = { ...DEFAULT_LIMITS, ...options.limits };
    if (limits.maxXmlChars < 1) {
        throw resourceLimit("invalid XML character limit");
    }
    checkpoint(options.signal);
    const byteLimit = limits.maxXmlChars > Math.floor(Number.MAX_SAFE_INTEGER / 4)
        ? Number.MAX_SAFE_INTEGER
        : limits.maxXmlChars * 4;
    const bytes = await readBoundedStream(source, byteLimit, options.signal);
    try {
        let text;
        try {
            text = utf8Decode(bytes, true);
        }
        catch {
            throw malformed("XML is not valid UTF-8");
        }
        if (text.charCodeAt(0) === 0xfeff) {
            text = text.slice(1);
        }
        checkpoint(options.signal);
        return parseXmlText(text, limits, options);
    }
    finally {
        bytes.fill(0);
    }
}
/**
 * Parses a UTF-8 byte array or string as bounded XML.
 *
 * @param input XML text or UTF-8 bytes.
 * @param options Parser limits, root requirement, and optional cancellation signal.
 * @returns The parsed XML document.
 * @throws {KeePassError} For malformed or unsupported XML, exceeded limits, or cancellation.
 * @example
 * ```ts
 * import { importXml } from "@neotales/keepass";
 * const database = await importXml('<KeePassFile><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID></Group></Root></KeePassFile>');
 * ```
 */
export async function parseXml(input, options = {}) {
    if (typeof input !== "string") {
        const source = new ReadableStream({
            start(controller) {
                controller.enqueue(input);
                controller.close();
            },
        });
        return await parseXmlStream(source, options);
    }
    if (input.length > (options.limits?.maxXmlChars ?? DEFAULT_LIMITS.maxXmlChars)) {
        throw resourceLimit("XML exceeds the configured character limit");
    }
    return parseXmlText(input, { ...DEFAULT_LIMITS, ...options.limits }, options);
}
function parseXmlText(text, limits, options) {
    if (text.length > limits.maxXmlChars) {
        throw resourceLimit("XML exceeds the configured character limit");
    }
    validateXmlCharacters(text);
    const document = { root: undefined };
    const stack = [];
    let offset = 0;
    let rootClosed = false;
    while (offset < text.length) {
        checkpoint(options.signal);
        if (text[offset] !== "<") {
            const next = text.indexOf("<", offset);
            const end = next < 0 ? text.length : next;
            const raw = text.slice(offset, end);
            if (stack.length === 0) {
                if (!whitespacePattern.test(raw)) {
                    throw malformed("text is not allowed outside the XML root");
                }
            }
            else {
                const node = stack[stack.length - 1];
                if (node.children.length > 0 && !whitespacePattern.test(raw)) {
                    throw malformed("mixed XML content is not supported");
                }
                node.text += decodeEntities(raw, limits.maxXmlChars);
                checkTextLength(node, limits.maxXmlChars);
            }
            offset = end;
            continue;
        }
        if (text.startsWith("<!--", offset)) {
            const end = text.indexOf("-->", offset + 4);
            if (end < 0) {
                throw malformed("unterminated XML comment");
            }
            offset = end + 3;
            continue;
        }
        if (text.startsWith("<!", offset)) {
            // Comments handled above; CDATA and any other markup declaration
            // (DOCTYPE/ENTITY/etc.) are forbidden here, outside comment content.
            if (text.startsWith("<![CDATA[", offset)) {
                throw unsupportedXml("CDATA sections are not supported by the KDBX XML policy");
            }
            throw unsupportedXml("DTD and entity declarations are forbidden");
        }
        if (text.startsWith("<?", offset)) {
            const end = text.indexOf("?>", offset + 2);
            if (end < 0) {
                throw malformed("unterminated XML processing instruction");
            }
            const value = text.slice(offset + 2, end);
            if (value.startsWith("xml ") || value.startsWith("xml\t") ||
                value.startsWith("xml\n") ||
                value.startsWith("xml\r")) {
                if (document.declaration !== undefined || stack.length !== 0) {
                    throw malformed("XML declaration must precede the root");
                }
                document.declaration = value;
            }
            offset = end + 2;
            continue;
        }
        if (text.startsWith("<![CDATA[", offset)) {
            throw unsupportedXml("CDATA sections are not supported by the KDBX XML policy");
        }
        if (text.startsWith("<!", offset)) {
            throw unsupportedXml("DTD and entity declarations are forbidden");
        }
        if (text.startsWith("</", offset)) {
            const end = text.indexOf(">", offset + 2);
            if (end < 0) {
                throw malformed("unterminated XML end tag");
            }
            const name = text.slice(offset + 2, end).trim();
            if (!namePattern.test(name)) {
                throw malformed("invalid XML end element name");
            }
            const current = stack.pop();
            if (current === undefined || current.name !== name) {
                throw malformed("mismatched XML end element");
            }
            if (stack.length === 0) {
                rootClosed = true;
            }
            offset = end + 1;
            continue;
        }
        const tag = readStartTag(text, offset, limits.maxXmlChars);
        if (stack.length === 0 && rootClosed) {
            throw malformed("XML contains more than one root element");
        }
        if (stack.length >= limits.maxXmlDepth) {
            throw resourceLimit("XML nesting exceeds the configured limit");
        }
        const node = new XmlNode(tag.name);
        for (const attribute of tag.attributes) {
            node.attributes.set(attribute.name, attribute.value);
        }
        if (stack.length === 0) {
            if (document.root !== undefined) {
                throw malformed("XML contains more than one root element");
            }
            document.root = node;
        }
        else {
            node.parent = stack[stack.length - 1];
            stack[stack.length - 1].children.push(node);
        }
        if (!tag.selfClosing) {
            stack.push(node);
        }
        offset = tag.end;
    }
    if (stack.length > 0) {
        throw malformed("unterminated XML element");
    }
    if (document.root === undefined) {
        throw malformed("XML is missing its root element");
    }
    if (options.expectedRoot !== undefined &&
        document.root.name !== options.expectedRoot) {
        throw malformed(`XML root must be ${options.expectedRoot}`);
    }
    return document;
}
function readStartTag(text, start, maximum) {
    let offset = start + 1;
    const nameStart = offset;
    while (offset < text.length && !/[\s/>]/.test(text[offset])) {
        offset += 1;
    }
    const name = text.slice(nameStart, offset);
    if (!namePattern.test(name)) {
        throw malformed("invalid XML element name");
    }
    const attributes = [];
    const seen = new Set();
    let selfClosing = false;
    while (offset < text.length) {
        while (offset < text.length && /\s/.test(text[offset])) {
            offset += 1;
        }
        if (offset >= text.length) {
            throw malformed("unterminated XML start tag");
        }
        if (text[offset] === ">") {
            offset += 1;
            break;
        }
        if (text[offset] === "/") {
            if (offset + 1 >= text.length || text[offset + 1] !== ">") {
                throw malformed("invalid XML self-closing tag");
            }
            selfClosing = true;
            offset += 2;
            break;
        }
        const attributeStart = offset;
        while (offset < text.length && !/[\s=/>]/.test(text[offset])) {
            offset += 1;
        }
        const attributeName = text.slice(attributeStart, offset);
        if (!namePattern.test(attributeName) || seen.has(attributeName)) {
            throw malformed("duplicate or invalid XML attribute");
        }
        seen.add(attributeName);
        while (offset < text.length && /\s/.test(text[offset])) {
            offset += 1;
        }
        if (text[offset] !== "=") {
            throw malformed("XML attributes must have values");
        }
        offset += 1;
        while (offset < text.length && /\s/.test(text[offset])) {
            offset += 1;
        }
        const quote = text[offset];
        if (quote !== '"' && quote !== "'") {
            throw malformed("XML attribute values must be quoted");
        }
        offset += 1;
        const valueStart = offset;
        while (offset < text.length && text[offset] !== quote) {
            if (text[offset] === "<") {
                throw malformed("XML attribute values cannot contain '<'");
            }
            offset += 1;
        }
        if (offset >= text.length) {
            throw malformed("unterminated XML attribute value");
        }
        const value = decodeEntities(text.slice(valueStart, offset), maximum);
        attributes.push({ name: attributeName, value });
        offset += 1;
    }
    return { name, attributes, selfClosing, end: offset };
}
function decodeEntities(value, maximum) {
    let output = "";
    let offset = 0;
    while (offset < value.length) {
        const amp = value.indexOf("&", offset);
        if (amp < 0) {
            output += value.slice(offset);
            break;
        }
        output += value.slice(offset, amp);
        const end = value.indexOf(";", amp + 1);
        if (end < 0 || end - amp > 32) {
            throw malformed("unterminated XML entity");
        }
        const entity = value.slice(amp + 1, end);
        if (entity === "amp") {
            output += "&";
        }
        else if (entity === "lt") {
            output += "<";
        }
        else if (entity === "gt") {
            output += ">";
        }
        else if (entity === "quot") {
            output += '"';
        }
        else if (entity === "apos") {
            output += "'";
        }
        else if (/^#(?:[0-9]+|[xX][0-9a-fA-F]+)$/.test(entity)) {
            const code = entity[1] === "x" || entity[1] === "X"
                ? Number.parseInt(entity.slice(2), 16)
                : Number.parseInt(entity.slice(1), 10);
            if (!Number.isSafeInteger(code) || !isXmlChar(code)) {
                throw malformed("invalid XML numeric character reference");
            }
            output += String.fromCodePoint(code);
        }
        else {
            throw unsupportedXml("external and named XML entities are forbidden");
        }
        offset = end + 1;
        if (output.length > maximum) {
            throw resourceLimit("XML text exceeds the configured character limit");
        }
    }
    return output;
}
function isXmlChar(code) {
    return code === 0x9 || code === 0xa || code === 0xd ||
        (code >= 0x20 && code <= 0xd7ff) ||
        (code >= 0xe000 && code <= 0xfffd) ||
        (code >= 0x10000 && code <= 0x10ffff);
}
function validateXmlCharacters(text) {
    for (const character of text) {
        const code = character.codePointAt(0);
        if (code === 0x9 || code === 0xa || code === 0xd ||
            (code >= 0x20 && code <= 0xd7ff) ||
            (code >= 0xe000 && code <= 0xfffd) ||
            (code >= 0x10000 && code <= 0x10ffff)) {
            continue;
        }
        throw malformed("XML contains an invalid character");
    }
}
function checkTextLength(node, maximum) {
    if (node.text.length > maximum) {
        throw resourceLimit("XML text node exceeds the configured character limit");
    }
}
function checkpoint(signal) {
    if (signal?.aborted) {
        throw cancelled();
    }
}
function unsupportedXml(message) {
    return unsupported(message);
}
