import "reflect-metadata";
import { BasicConstraintsExtension, ExtendedKeyUsageExtension, KeyUsageFlags, KeyUsagesExtension, Pkcs10CertificateRequestGenerator, SubjectAlternativeNameExtension, X509Certificate, X509CertificateGenerator, } from "@peculiar/x509";
export { parsePqCertificate, PQ_OIDS, verifyPqCertificateSignature } from "./pq.js";
export { issuePqCertificate } from "./pq_issue.js";
export { OpenSshCertificateError, parseOpenSshCertificate, verifyOpenSshCertificate, } from "./openssh_certificate.js";
/** Standard X.509 key usage masks (RFC 5280). Combine with bitwise OR. */
export const CertificateKeyUsage = Object.freeze({
    digitalSignature: KeyUsageFlags.digitalSignature,
    contentCommitment: KeyUsageFlags.nonRepudiation,
    keyEncipherment: KeyUsageFlags.keyEncipherment,
    dataEncipherment: KeyUsageFlags.dataEncipherment,
    keyAgreement: KeyUsageFlags.keyAgreement,
    keyCertSign: KeyUsageFlags.keyCertSign,
    cRLSign: KeyUsageFlags.cRLSign,
    encipherOnly: KeyUsageFlags.encipherOnly,
    decipherOnly: KeyUsageFlags.decipherOnly,
});
const MAX_SUBJECT_LENGTH = 4096;
const MAX_SAN_COUNT = 100;
const MAX_EKU_COUNT = 100;
const MAX_OID_LENGTH = 128;
const MAX_VALIDITY_MS = 398 * 24 * 60 * 60 * 1000;
const DEFAULT_VALIDITY_MS = 90 * 24 * 60 * 60 * 1000;
const SIGNING_ALGORITHM = { name: "ECDSA", namedCurve: "P-256" };
function validateCertificateOptions(options) {
    const validityMs = options.validityMs ?? DEFAULT_VALIDITY_MS;
    if (!Number.isFinite(validityMs) || validityMs <= 0 || validityMs > MAX_VALIDITY_MS) {
        throw new RangeError("Certificate validity must be greater than zero and no more than 398 days");
    }
    if (!options.subject.trim())
        throw new TypeError("Certificate subject must not be empty");
    if (options.subject.length > MAX_SUBJECT_LENGTH) {
        throw new RangeError(`Certificate subject must not exceed ${MAX_SUBJECT_LENGTH} characters`);
    }
    if (options.serialNumber !== undefined && !/^[0-9a-f]+$/i.test(options.serialNumber.replace(/^0+/, "") || "")) {
        throw new TypeError("Serial number must be a positive hexadecimal integer");
    }
    const normalizedSerial = options.serialNumber?.replace(/^0+/, "") ?? "";
    if (normalizedSerial.length > 40 || (normalizedSerial.length === 40 && parseInt(normalizedSerial[0], 16) > 7)) {
        throw new RangeError("Serial number must not exceed the RFC 5280 limit of 20 octets");
    }
    validateRequestExtensions(options);
    return validityMs;
}
function validateRequestExtensions(options) {
    const dnsNames = options.dnsNames ?? [];
    const ipAddresses = options.ipAddresses ?? [];
    const extendedKeyUsages = options.extendedKeyUsages ?? [];
    const keyUsages = options.keyUsages;
    if (keyUsages !== undefined &&
        (!Number.isInteger(keyUsages) || keyUsages <= 0 || (keyUsages & ~0x1ff) !== 0)) {
        throw new RangeError("Key usage must be a non-zero combination of defined X.509 usage flags");
    }
    if (dnsNames.length + ipAddresses.length > MAX_SAN_COUNT) {
        throw new RangeError(`A certificate may contain at most ${MAX_SAN_COUNT} DNS/IP SANs`);
    }
    if (dnsNames.some((name) => !name || name.length > 253)) {
        throw new RangeError("DNS SAN values must contain 1 to 253 characters");
    }
    if (ipAddresses.some((address) => !address || address.length > 45)) {
        throw new RangeError("IP SAN values must contain 1 to 45 characters");
    }
    if (extendedKeyUsages.length > MAX_EKU_COUNT) {
        throw new RangeError(`A certificate may contain at most ${MAX_EKU_COUNT} EKUs`);
    }
    if (extendedKeyUsages.some((oid) => oid.length > MAX_OID_LENGTH || !/^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))+$/u.test(oid))) {
        throw new TypeError("Each EKU must be a dotted-decimal object identifier of at most 128 characters");
    }
}
function algorithmParams(algorithm) {
    if (algorithm === "ECDSA")
        return SIGNING_ALGORITHM;
    if (algorithm === "ECDSA-P384")
        return { name: "ECDSA", namedCurve: "P-384" };
    if (algorithm === "ECDSA-P521")
        return { name: "ECDSA", namedCurve: "P-521" };
    if (algorithm === "Ed25519")
        return { name: "Ed25519" };
    if (algorithm === "RSA")
        return { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };
    throw new TypeError("Unsupported certificate algorithm");
}
function signingAlgorithm(algorithm) {
    if (algorithm === "ECDSA")
        return { name: "ECDSA", hash: "SHA-256" };
    if (algorithm === "ECDSA-P384")
        return { name: "ECDSA", hash: "SHA-384" };
    if (algorithm === "ECDSA-P521")
        return { name: "ECDSA", hash: "SHA-512" };
    if (algorithm === "Ed25519")
        return { name: "Ed25519" };
    return { name: "RSASSA-PKCS1-v1_5" };
}
function signingAlgorithmForKey(key) {
    if (key.algorithm.name === "ECDSA") {
        const curve = key.algorithm.namedCurve;
        const hash = curve === "P-384" ? "SHA-384" : curve === "P-521" ? "SHA-512" : "SHA-256";
        return { name: "ECDSA", hash };
    }
    if (key.algorithm.name === "Ed25519")
        return { name: "Ed25519" };
    if (key.algorithm.name === "RSASSA-PKCS1-v1_5")
        return { name: key.algorithm.name };
    throw new TypeError("Unsupported issuer signing key algorithm");
}
function certificateAlgorithmForKey(key) {
    if (key.algorithm.name === "ECDSA") {
        const curve = key.algorithm.namedCurve;
        if (curve === "P-256")
            return "ECDSA";
        if (curve === "P-384")
            return "ECDSA-P384";
        if (curve === "P-521")
            return "ECDSA-P521";
    }
    if (key.algorithm.name === "Ed25519")
        return "Ed25519";
    if (key.algorithm.name === "RSASSA-PKCS1-v1_5")
        return "RSA";
    throw new TypeError("Unsupported issuer key algorithm for default subject-key generation");
}
async function createKeyPair(algorithm) {
    try {
        return await crypto.subtle.generateKey(algorithmParams(algorithm), false, ["sign", "verify"]);
    }
    catch (error) {
        if (error instanceof DOMException && error.name === "NotSupportedError") {
            throw new DOMException(`Web Crypto provider does not support requested ${algorithm} keys`, "NotSupportedError");
        }
        throw error;
    }
}
function requestExtensions(options) {
    const extensions = [];
    if (options.dnsNames?.length || options.ipAddresses?.length) {
        const names = [
            ...(options.dnsNames ?? []).map((value) => ({ type: "dns", value })),
            ...(options.ipAddresses ?? []).map((value) => ({ type: "ip", value })),
        ];
        extensions.push(new SubjectAlternativeNameExtension(names));
    }
    extensions.push(new KeyUsagesExtension(options.keyUsages ?? 1, true));
    if (options.extendedKeyUsages?.length) {
        extensions.push(new ExtendedKeyUsageExtension([...options.extendedKeyUsages]));
    }
    return extensions;
}
function subjectIdentityExtensions(options) {
    const extensions = [];
    if (options.dnsNames?.length || options.ipAddresses?.length) {
        const names = [
            ...(options.dnsNames ?? []).map((value) => ({ type: "dns", value })),
            ...(options.ipAddresses ?? []).map((value) => ({ type: "ip", value })),
        ];
        extensions.push(new SubjectAlternativeNameExtension(names));
    }
    if (options.extendedKeyUsages?.length) {
        extensions.push(new ExtendedKeyUsageExtension([...options.extendedKeyUsages]));
    }
    return extensions;
}
/** Creates an ephemeral keypair whose private key is nonextractable. */
export async function generateSyntheticKeyPair(options = {}) {
    return await createKeyPair(options.algorithm ?? "ECDSA");
}
/** Creates a self-signed CA certificate using an ephemeral nonextractable key. */
export async function createCertificateAuthority(options) {
    const validityMs = validateCertificateOptions(options);
    if (options.pathLength !== undefined &&
        (!Number.isInteger(options.pathLength) || options.pathLength < 0)) {
        throw new RangeError("CA path length must be a non-negative integer");
    }
    if (((options.keyUsages ?? 32) & 32) === 0) {
        throw new TypeError("CA key usage must include keyCertSign");
    }
    const algorithm = options.algorithm ?? "ECDSA";
    const keys = await createKeyPair(algorithm);
    const now = new Date();
    const certificate = await X509CertificateGenerator.createSelfSigned({
        name: options.subject,
        keys,
        serialNumber: options.serialNumber ?? randomSerial(),
        notBefore: now,
        notAfter: new Date(now.getTime() + validityMs),
        signingAlgorithm: signingAlgorithm(algorithm),
        extensions: [
            new BasicConstraintsExtension(true, options.pathLength, true),
            new KeyUsagesExtension(options.keyUsages ?? 32, true),
            ...subjectIdentityExtensions(options),
        ],
    });
    return { certificate, keys };
}
/** Issues a certificate after checking issuer CA constraints and key usage. The issuer key match is checked after signing; the issuer certificate's own signature and path are not validated. */
export async function issueCertificate(issuer, issuerPrivateKey, options) {
    const validityMs = validateCertificateOptions(options);
    if (!options.isCertificateAuthority && options.pathLength !== undefined) {
        throw new TypeError("pathLength is only valid when issuing a CA certificate");
    }
    if (!options.isCertificateAuthority &&
        ((options.keyUsages ?? 1) & KeyUsageFlags.keyCertSign) !== 0) {
        throw new TypeError("keyCertSign usage is only valid when issuing a CA certificate");
    }
    const constraints = issuer.getExtension(BasicConstraintsExtension);
    const issuerUsage = issuer.getExtension(KeyUsagesExtension);
    if (!constraints?.ca || !issuerUsage || !(issuerUsage.usages & KeyUsageFlags.keyCertSign)) {
        throw new TypeError("Issuer must have CA basic constraints and keyCertSign usage");
    }
    if (options.isCertificateAuthority) {
        if (!Number.isInteger(options.pathLength) || options.pathLength < 0) {
            throw new RangeError("Intermediate CA issuance requires a non-negative path length");
        }
        if (constraints.pathLength !== undefined && options.pathLength >= constraints.pathLength) {
            throw new RangeError("Intermediate CA path length must be less than the issuer path length");
        }
        if (((options.keyUsages ?? KeyUsageFlags.keyCertSign) & KeyUsageFlags.keyCertSign) === 0) {
            throw new TypeError("CA key usage must include keyCertSign");
        }
    }
    if (issuerPrivateKey.type !== "private" || issuerPrivateKey.extractable) {
        throw new TypeError("Issuer signing key must be a nonextractable private key");
    }
    const algorithm = options.algorithm ?? certificateAlgorithmForKey(issuerPrivateKey);
    const now = new Date();
    const requestedEnd = options.validityMs === undefined
        ? Math.min(now.getTime() + DEFAULT_VALIDITY_MS, issuer.notAfter.getTime())
        : now.getTime() + validityMs;
    if (now < issuer.notBefore || now >= issuer.notAfter || requestedEnd > issuer.notAfter.getTime()) {
        throw new RangeError("Issued certificate validity must be within the issuer certificate validity");
    }
    const keys = options.publicKey ? undefined : await createKeyPair(algorithm);
    const certificate = await X509CertificateGenerator.create({
        subject: options.subject,
        issuer: issuer.subjectName,
        publicKey: options.publicKey ?? keys.publicKey,
        signingKey: issuerPrivateKey,
        serialNumber: options.serialNumber ?? randomSerial(),
        notBefore: now,
        notAfter: new Date(requestedEnd),
        signingAlgorithm: signingAlgorithmForKey(issuerPrivateKey),
        extensions: [
            new BasicConstraintsExtension(options.isCertificateAuthority ?? false, options.pathLength, options.isCertificateAuthority ?? false),
            ...(options.isCertificateAuthority
                ? [
                    new KeyUsagesExtension(options.keyUsages ?? KeyUsageFlags.keyCertSign, true),
                    ...subjectIdentityExtensions(options),
                ]
                : requestExtensions(options)),
        ],
    });
    if (!await verifyCertificateSignature(certificate, issuer)) {
        throw new TypeError("Issuer private key does not match issuer certificate public key");
    }
    return { certificate, keys };
}
/** Creates a self-signed PKCS#10 CSR using a fresh nonextractable private key. */
export async function createCertificateRequest(options) {
    if (!options.subject.trim())
        throw new TypeError("Certificate subject must not be empty");
    if (options.subject.length > MAX_SUBJECT_LENGTH) {
        throw new RangeError(`Certificate subject must not exceed ${MAX_SUBJECT_LENGTH} characters`);
    }
    validateRequestExtensions(options);
    const algorithm = options.algorithm ?? "ECDSA";
    const keys = await createKeyPair(algorithm);
    const request = await Pkcs10CertificateRequestGenerator.create({
        name: options.subject,
        keys,
        signingAlgorithm: signingAlgorithm(algorithm),
        extensions: requestExtensions(options),
    });
    return { request, keys };
}
/** Checks the CSR's proof-of-possession signature; does not validate identity or trust. */
export async function verifyCertificateRequest(request) {
    return await request.verify();
}
/** Issues from a verified CSR public key; subject and extensions come only from caller options. */
export async function issueCertificateFromRequest(issuer, issuerPrivateKey, request, options) {
    if (!await verifyCertificateRequest(request)) {
        throw new TypeError("Certificate request proof-of-possession signature is invalid");
    }
    const result = await issueCertificate(issuer, issuerPrivateKey, {
        ...options,
        publicKey: await request.publicKey.export(),
    });
    return { certificate: result.certificate };
}
/** Verifies only a certificate's signature against the supplied issuer certificate. */
export async function verifyCertificateSignature(certificate, issuer) {
    if (certificate.issuer !== issuer.subject)
        return false;
    return await certificate.verify({ publicKey: issuer.publicKey, signatureOnly: true });
}
/** Reports known SAN, key usage and EKU values alongside all extension OIDs. */
export function inspectCertificateExtensions(certificate) {
    return certificate.extensions.map((extension) => {
        const result = {
            oid: extension.type,
            critical: extension.critical,
        };
        if (extension.type === "2.5.29.17") {
            result.subjectAlternativeNames = certificate.getExtension(SubjectAlternativeNameExtension).names.items.map(({ type, value }) => ({ type, value }));
        }
        else if (extension.type === "2.5.29.15") {
            const usage = certificate.getExtension(KeyUsagesExtension).usages;
            result.keyUsages = Object.entries(CertificateKeyUsage).filter(([, flag]) => usage & flag).map(([name]) => name);
        }
        else if (extension.type === "2.5.29.37") {
            result.extendedKeyUsages = certificate.getExtension(ExtendedKeyUsageExtension).usages.map(String);
        }
        return result;
    });
}
function randomSerial() {
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    bytes[0] &= 0x7f;
    bytes[0] |= 1;
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
export * from "./oids.js";
export * from "./pem.js";
export * from "./ssh_wire.js";
function certificate(input) {
    if (typeof input === "string")
        return new X509Certificate(input);
    const copy = Uint8Array.from(input);
    const parsed = new X509Certificate(copy.buffer);
    const der = new Uint8Array(parsed.rawData);
    if (der.length !== copy.length || der.some((byte, index) => byte !== copy[index])) {
        throw new TypeError("Certificate DER input contains trailing or non-canonical data");
    }
    return parsed;
}
/**
 * Parses DER bytes or PEM text into a snapshot of public certificate fields.
 * Parsing does not verify a signature, chain, revocation status, or trust.
 */
export function parseCertificate(input) {
    const parsed = certificate(input);
    return {
        subject: parsed.subject,
        issuer: parsed.issuer,
        serialNumber: parsed.serialNumber,
        notBefore: new Date(parsed.notBefore),
        notAfter: new Date(parsed.notAfter),
        signatureAlgorithm: parsed.signatureAlgorithm.name,
    };
}
/** Converts DER bytes or PEM text to canonical PEM; does not validate trust. */
export function certificateToPem(input) {
    return certificate(input).toString("pem");
}
/** Converts PEM text or DER bytes to DER bytes; does not validate trust. */
export function certificateToDer(input) {
    return new Uint8Array(certificate(input).rawData);
}
/** Returns lowercase SHA-256 hex of the certificate DER; does not validate trust. */
export async function certificateSha256(input) {
    const der = certificateToDer(input);
    const digest = await crypto.subtle.digest("SHA-256", der.slice().buffer);
    return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}
