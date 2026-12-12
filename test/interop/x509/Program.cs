using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

static void Require(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}

static void VerifyChain(byte[] rootDer, byte[] intermediateDer, byte[] leafDer)
{
    using var root = new X509Certificate2(rootDer);
    using var intermediate = new X509Certificate2(intermediateDer);
    using var leaf = new X509Certificate2(leafDer);
    using var chain = new X509Chain();
    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
    chain.ChainPolicy.CustomTrustStore.Add(root);
    chain.ChainPolicy.ExtraStore.Add(intermediate);
    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
    chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
    Require(chain.Build(leaf), "X509Chain did not verify the in-memory chain: " +
        string.Join("; ", chain.ChainStatus.Select(status => status.StatusInformation.Trim())));
}

using var input = JsonDocument.Parse(Console.In.ReadToEnd());
var values = input.RootElement;
byte[] Bytes(string name) => Convert.FromBase64String(values.GetProperty(name).GetString()!);

VerifyChain(Bytes("root"), Bytes("intermediate"), Bytes("leaf"));
VerifyChain(Bytes("commonRoot"), Bytes("commonIntermediate"), Bytes("commonLeaf"));
using var intermediate = new X509Certificate2(Bytes("intermediate"));
using var leaf = new X509Certificate2(Bytes("leaf"));
Require(leaf.Subject.Contains("service.synthetic.test", StringComparison.Ordinal), "Leaf subject mismatch");
Require(leaf.Issuer == intermediate.Subject, "Leaf issuer mismatch");
Require(leaf.NotBefore <= DateTime.UtcNow && leaf.NotAfter > DateTime.UtcNow, "Leaf is not currently valid");
var san = leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
Require(san.EnumerateDnsNames().Contains("service.synthetic.test"), "DNS SAN missing");
Require(san.EnumerateIPAddresses().Any(address => address.ToString() == "127.0.0.1"), "IP SAN missing");
var eku = leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single();
Require(eku.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == "1.3.6.1.5.5.7.3.1"), "Server EKU missing");
var usage = leaf.Extensions.OfType<X509KeyUsageExtension>().Single();
Require((usage.KeyUsages & X509KeyUsageFlags.DigitalSignature) != 0, "DigitalSignature usage missing");

var csr = Bytes("csr");
var request = CertificateRequest.LoadSigningRequest(
    csr,
    HashAlgorithmName.SHA256,
    CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
Require(request.SubjectName.Name?.Contains("request.synthetic.test", StringComparison.Ordinal) == true,
    "CSR subject mismatch");
var rustRequest = CertificateRequest.LoadSigningRequest(
    Bytes("rustCsr"),
    HashAlgorithmName.SHA384,
    CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
Require(rustRequest.SubjectName.Name?.Contains("rust-request.synthetic.test", StringComparison.Ordinal) == true,
    "Rust-produced CSR subject mismatch");

// Produce a separate public-only .NET fixture for the JS parser. The generated
// private key never leaves this process and only the public DER is returned.
using var independentKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var independentRequest = new CertificateRequest("CN=dotnet.synthetic.test", independentKey, HashAlgorithmName.SHA256);
independentRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
independentRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(independentRequest.PublicKey, false));
using var independentCertificate = independentRequest.CreateSelfSigned(
    DateTimeOffset.UtcNow.AddMinutes(-2),
    DateTimeOffset.UtcNow.AddHours(2));

Console.Write(JsonSerializer.Serialize(new {
    ok = true,
    dotnetCertificate = Convert.ToBase64String(independentCertificate.RawData),
    dotnetSignatureAlgorithm = independentCertificate.SignatureAlgorithm.Value,
}));
