import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { PQ_OIDS } from "./oids.js";
import { X509Error } from "./errors.js";
export { PQ_OIDS };
const ML_DSA_LENGTHS = {
    mldsa44: { publicKey: 1312, signature: 2420 },
    mldsa65: { publicKey: 1952, signature: 3309 },
    mldsa87: { publicKey: 2592, signature: 4627 },
};
const ML_KEM_KEY_LENGTHS = {
    mlkem512: 800,
    mlkem768: 1184,
    mlkem1024: 1568,
};
function readTlv(bytes, offset, limit) {
    if (offset >= limit) {
        throw new X509Error("X509_FORMAT", "Truncated DER value");
    }
    const start = offset;
    const tag = bytes[offset++];
    if ((tag & 0x1f) === 0x1f || offset >= limit) {
        throw new X509Error("X509_FORMAT", "Unsupported or truncated DER tag");
    }
    const first = bytes[offset++];
    let length;
    if (first < 0x80)
        length = first;
    else {
        const count = first & 0x7f;
        if (count === 0 || count > 4 || offset + count > limit || bytes[offset] === 0) {
            throw new X509Error("X509_FORMAT", "Invalid DER length");
        }
        length = 0;
        for (let index = 0; index < count; index++) {
            length = length * 256 + bytes[offset++];
        }
        if (length < 128) {
            throw new X509Error("X509_FORMAT", "Non-minimal DER length");
        }
    }
    const content = offset;
    const end = content + length;
    if (end > limit) {
        throw new X509Error("X509_FORMAT", "DER value exceeds its container");
    }
    return { tag, start, content, end };
}
function children(bytes, container) {
    const result = [];
    for (let offset = container.content; offset < container.end;) {
        const item = readTlv(bytes, offset, container.end);
        result.push(item);
        offset = item.end;
    }
    return result;
}
function oid(bytes, item) {
    if (item.tag !== 0x06 || item.content === item.end) {
        throw new X509Error("X509_FORMAT", "Expected DER OBJECT IDENTIFIER");
    }
    const values = [];
    let value = 0;
    let open = false;
    for (let index = item.content; index < item.end; index++) {
        const byte = bytes[index];
        if (!open && byte === 0x80) {
            throw new X509Error("X509_FORMAT", "Non-minimal OBJECT IDENTIFIER arc");
        }
        value = value * 128 + (byte & 0x7f);
        if (!Number.isSafeInteger(value)) {
            throw new X509Error("X509_FORMAT", "OBJECT IDENTIFIER arc is too large");
        }
        open = (byte & 0x80) !== 0;
        if (!open) {
            values.push(value);
            value = 0;
        }
    }
    if (open || values.length === 0) {
        throw new X509Error("X509_FORMAT", "Truncated OBJECT IDENTIFIER");
    }
    const first = values.shift();
    const arc0 = Math.min(Math.floor(first / 40), 2);
    return [arc0, first - arc0 * 40, ...values].join(".");
}
function algorithm(bytes, item) {
    if (item.tag !== 0x30) {
        throw new X509Error("X509_FORMAT", "Expected AlgorithmIdentifier SEQUENCE");
    }
    const fields = children(bytes, item);
    if (fields.length < 1 || fields.length > 2) {
        throw new X509Error("X509_FORMAT", "Malformed AlgorithmIdentifier");
    }
    const value = oid(bytes, fields[0]);
    if ((classifySignature(value) || classifyKey(value)) && fields.length !== 1) {
        throw new X509Error("X509_FORMAT", "PQ AlgorithmIdentifier parameters must be absent");
    }
    return value;
}
function classifySignature(value) {
    for (const name of ["mldsa44", "mldsa65", "mldsa87"]) {
        if (PQ_OIDS[name] === value)
            return name;
    }
    return null;
}
function classifyKey(value) {
    const signature = classifySignature(value);
    if (signature)
        return signature;
    for (const name of ["mlkem512", "mlkem768", "mlkem1024"]) {
        if (PQ_OIDS[name] === value)
            return name;
    }
    return null;
}
/**
 * Parses the certificate envelope and identifies RFC 9881 / RFC 9935 algorithms.
 * Rejects trailing bytes, non-minimal DER lengths, and any PQ AlgorithmIdentifier
 * parameters (including NULL). This is parsing only; it establishes no trust.
 *
 * @param input DER-encoded certificate.
 * @returns Parsed envelope and key data.
 * @throws {X509Error} With code `X509_FORMAT` for malformed or unsupported DER.
 * @example
 * ```ts
 * import { parsePqCertificate } from "@neotales/x509";
 * declare const der: Uint8Array;
 * const certificate = parsePqCertificate(der);
 * ```
 */
export function parsePqCertificate(input) {
    const bytes = Uint8Array.from(input);
    const certificate = readTlv(bytes, 0, bytes.length);
    if (certificate.tag !== 0x30 || certificate.end !== bytes.length) {
        throw new X509Error("X509_FORMAT", "Expected one complete DER Certificate");
    }
    const certFields = children(bytes, certificate);
    if (certFields.length !== 3 || certFields[0].tag !== 0x30 ||
        certFields[2].tag !== 0x03) {
        throw new X509Error("X509_FORMAT", "Malformed DER Certificate");
    }
    const tbsFields = children(bytes, certFields[0]);
    let index = tbsFields[0]?.tag === 0xa0 ? 1 : 0;
    if (tbsFields.length < index + 6) {
        throw new X509Error("X509_FORMAT", "Malformed TBSCertificate");
    }
    const tbsSignature = tbsFields[index + 1];
    const outerSignatureAlgorithm = algorithm(bytes, certFields[1]);
    if (algorithm(bytes, tbsSignature) !== outerSignatureAlgorithm) {
        throw new X509Error("X509_FORMAT", "Certificate signature AlgorithmIdentifiers do not match");
    }
    index += 4; // serial, signature, issuer, validity
    const subject = tbsFields[index++];
    const spki = tbsFields[index];
    if (!subject || subject.tag !== 0x30 || !spki || spki.tag !== 0x30) {
        throw new X509Error("X509_FORMAT", "Malformed SubjectPublicKeyInfo");
    }
    const spkiFields = children(bytes, spki);
    if (spkiFields.length !== 2 || spkiFields[1].tag !== 0x03) {
        throw new X509Error("X509_FORMAT", "Malformed SubjectPublicKeyInfo");
    }
    const signatureAlgorithm = classifySignature(outerSignatureAlgorithm);
    const subjectPublicKeyAlgorithm = classifyKey(algorithm(bytes, spkiFields[0]));
    const signatureBits = certFields[2];
    const publicBits = spkiFields[1];
    if (signatureBits.content === signatureBits.end ||
        bytes[signatureBits.content] !== 0 ||
        publicBits.content === publicBits.end || bytes[publicBits.content] !== 0) {
        throw new X509Error("X509_FORMAT", "PQ certificate BIT STRING must have zero unused bits");
    }
    const signature = bytes.slice(signatureBits.content + 1, signatureBits.end);
    const subjectPublicKey = bytes.slice(publicBits.content + 1, publicBits.end);
    if (signatureAlgorithm &&
        signature.length !== ML_DSA_LENGTHS[signatureAlgorithm].signature) {
        throw new X509Error("X509_FORMAT", `${signatureAlgorithm} signature must be ${ML_DSA_LENGTHS[signatureAlgorithm].signature} bytes`);
    }
    if (subjectPublicKeyAlgorithm) {
        const expectedKeyLength = subjectPublicKeyAlgorithm.startsWith("mlkem")
            ? ML_KEM_KEY_LENGTHS[subjectPublicKeyAlgorithm]
            : ML_DSA_LENGTHS[subjectPublicKeyAlgorithm].publicKey;
        if (subjectPublicKey.length !== expectedKeyLength) {
            throw new X509Error("X509_FORMAT", `${subjectPublicKeyAlgorithm} subject public key must be ${expectedKeyLength} bytes`);
        }
    }
    return {
        signatureAlgorithm,
        subjectPublicKeyAlgorithm,
        tbsCertificate: bytes.slice(certFields[0].start, certFields[0].end),
        signature,
        subjectPublicKey,
    };
}
/**
 * Verifies only a certificate's ML-DSA signature with the supplied issuer key.
 * Uses pinned noble ML-DSA with empty context over the exact DER TBSCertificate.
 * The issuer public key is raw RFC 9881 key data. This does not check issuer
 * identity, validity, extensions, chain, or trust. Returns false only when the selected
 * verifier reports an invalid signature. Backend errors are not suppressed.
 * An optional verifier override is security-sensitive and must implement pure
 * ML-DSA with empty context correctly; the pinned noble implementation is the
 * default.
 *
 * @param certificate Parsed certificate envelope.
 * @param issuerAlgorithm Issuer ML-DSA algorithm.
 * @param issuerPublicKey Raw issuer public key.
 * @param verifier Optional verifier override.
 * @returns Whether the signature verifies.
 * @throws {X509Error} With code `X509_FORMAT` for algorithm or length mismatches.
 * @throws {Error} If the verifier or cryptographic backend fails.
 * @example
 * ```ts
 * import { verifyPqCertificateSignature } from "@neotales/x509";
 * import type { ParsedPqCertificate } from "@neotales/x509";
 * declare const certificate: ParsedPqCertificate, publicKey: Uint8Array;
 * const valid = await verifyPqCertificateSignature(certificate, "mldsa44", publicKey);
 * ```
 */
export async function verifyPqCertificateSignature(certificate, issuerAlgorithm, issuerPublicKey, verifier) {
    if (!certificate.signatureAlgorithm) {
        throw new X509Error("X509_FORMAT", "Certificate does not use an identified ML-DSA signature");
    }
    if (issuerAlgorithm !== certificate.signatureAlgorithm) {
        throw new X509Error("X509_FORMAT", "Issuer key algorithm does not match certificate signature algorithm");
    }
    const lengths = ML_DSA_LENGTHS[issuerAlgorithm];
    if (issuerPublicKey.length !== lengths.publicKey) {
        throw new X509Error("X509_FORMAT", `ML-DSA public key must be ${lengths.publicKey} bytes`);
    }
    if (certificate.signature.length !== lengths.signature) {
        throw new X509Error("X509_FORMAT", `ML-DSA signature must be ${lengths.signature} bytes`);
    }
    if (verifier) {
        return await verifier(issuerAlgorithm, certificate.signature.slice(), certificate.tbsCertificate.slice(), Uint8Array.from(issuerPublicKey));
    }
    const primitive = issuerAlgorithm === "mldsa44"
        ? ml_dsa44
        : issuerAlgorithm === "mldsa65"
            ? ml_dsa65
            : ml_dsa87;
    return primitive.verify(certificate.signature.slice(), certificate.tbsCertificate.slice(), Uint8Array.from(issuerPublicKey), { context: new Uint8Array() });
}
