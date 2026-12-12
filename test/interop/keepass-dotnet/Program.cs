using System.Buffers.Binary;
using Neotales.KeePass;

const int MaxFrameBytes = 1024 * 1024;
const string Marker = "harmless-kdbx-marker-a84d";
const string FixturePassword = "harmless-kdbx-marker-a84d";

static async Task<byte[]> ReadFrameAsync(Stream input)
{
    var prefix = new byte[4];
    await input.ReadExactlyAsync(prefix);
    var length = BinaryPrimitives.ReadUInt32LittleEndian(prefix);
    if (length is 0 or > MaxFrameBytes) throw new InvalidDataException("Fixture frame is out of bounds.");
    var payload = new byte[checked((int)length)];
    await input.ReadExactlyAsync(payload);
    return payload;
}

static async Task WriteFrameAsync(Stream output, byte[] payload)
{
    if (payload.Length is 0 or > MaxFrameBytes) throw new InvalidDataException("Fixture frame is out of bounds.");
    var prefix = new byte[4];
    BinaryPrimitives.WriteUInt32LittleEndian(prefix, (uint)payload.Length);
    await output.WriteAsync(prefix);
    await output.WriteAsync(payload);
    await output.FlushAsync();
}

static void AssertFixture(KeePassDatabase database)
{
    var entry = database.FindEntryByPath("synthetic-nested-group/synthetic-entry")
        ?? throw new InvalidDataException("Synthetic entry missing.");
    if (database.Meta.DatabaseName != "synthetic-kdbx-interop" || entry.Title != "synthetic-entry" ||
        entry.UserName != "synthetic-user" || entry.Url != "https://synthetic.invalid/marker")
        throw new InvalidDataException("Synthetic document semantics differ.");
    var password = entry.GetProtected("Password")
        ?? throw new InvalidDataException("Synthetic protected marker missing.");
    if (password.RevealText() != Marker) throw new InvalidDataException("Synthetic protected marker differs.");
    var field = entry.Fields.SingleOrDefault(value => value.Key == "fixture-marker")
        ?? throw new InvalidDataException("Synthetic field missing.");
    if (field.Value.RevealText() != "field-marker-51c2") throw new InvalidDataException("Synthetic field differs.");
    var attachment = entry.Attachments.SingleOrDefault();
    if (attachment?.Name != "dummy-marker.bin" || attachment.Binary is null)
        throw new InvalidDataException("Synthetic attachment differs.");
    var attachmentBytes = new byte[attachment.Binary.Length];
    attachment.Binary.CopyTo(attachmentBytes);
    if (!attachmentBytes.AsSpan().SequenceEqual(new byte[] { 0x11, 0x80, 0x22, 0x00, 0x33 }))
        throw new InvalidDataException("Synthetic attachment bytes differ.");
}

static bool SameProtection(KdbxWriteOptions left, KdbxWriteOptions right)
{
    var leftArgon = left.Argon2;
    var rightArgon = right.Argon2;
    return left.Kdf == right.Kdf &&
        left.Cipher == right.Cipher &&
        left.Compression == right.Compression &&
        left.AesKdfRounds == right.AesKdfRounds &&
        left.HmacBlockBytes == right.HmacBlockBytes &&
        (leftArgon is null && rightArgon is null ||
            leftArgon is not null && rightArgon is not null &&
            leftArgon.Variant == rightArgon.Variant &&
            leftArgon.MemoryKiB == rightArgon.MemoryKiB &&
            leftArgon.Iterations == rightArgon.Iterations &&
            leftArgon.Parallelism == rightArgon.Parallelism &&
            leftArgon.Version == rightArgon.Version);
}

static async Task<int> MainAsync()
{
    var input = Console.OpenStandardInput();
    var output = Console.OpenStandardOutput();
    var cases = 0;
    while (true)
    {
        var ordinal = input.ReadByte();
        if (ordinal < 0) throw new EndOfStreamException();
        if (ordinal == 0xff) break;
        if (ordinal != cases || ordinal > 6) throw new InvalidDataException("Unexpected fixed fixture ordinal.");
        var bytes = await ReadFrameAsync(input);
        var inputVersion = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(8, 4));
        var expectedInputVersion = ordinal == 6 ? 0x00030001u : 0x00040001u;
        if (inputVersion != expectedInputVersion)
            throw new InvalidDataException("Synthetic KDBX version differs from the fixed matrix.");
        using var source = new MemoryStream(bytes, writable: false);
        using var database = await KdbxFile.LoadAsync(source, FixturePassword.AsMemory());
        AssertFixture(database);
        var sourceOptions = database.SourceWriteOptions
            ?? throw new InvalidDataException("Source KDF options missing.");
        using var rewritten = new MemoryStream();
        await KdbxFile.SaveAsync(database, rewritten, FixturePassword.AsMemory(), sourceOptions);
        var returned = rewritten.ToArray();
        var outputVersion = BinaryPrimitives.ReadUInt32LittleEndian(returned.AsSpan(8, 4));
        if (outputVersion != 0x00040001u)
            throw new InvalidDataException("The .NET writer did not emit KDBX 4.1.");
        using var verificationStream = new MemoryStream(returned, writable: false);
        using var verification = await KdbxFile.LoadAsync(verificationStream, FixturePassword.AsMemory());
        AssertFixture(verification);
        var verifiedOptions = verification.SourceWriteOptions
            ?? throw new InvalidDataException("Rewritten KDF options missing.");
        if (!SameProtection(verifiedOptions, sourceOptions))
            throw new InvalidDataException("KDF or cipher changed during the round trip.");
        await WriteFrameAsync(output, returned);
        cases++;
    }
    if (cases != 7) throw new InvalidDataException("Fixed fixture matrix was incomplete.");
    return 0;
}

try
{
    return await MainAsync();
}
catch
{
    Console.Error.WriteLine("Synthetic .NET KDBX bridge failed.");
    return 1;
}
