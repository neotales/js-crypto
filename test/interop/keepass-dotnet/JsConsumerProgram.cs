using System.Buffers.Binary;
using Neotales.KeePass;

const int MaxFrameBytes = 1024 * 1024;
const string Marker = "harmless-kdbx-marker-a84d";
static (string Name, KdbxOuterCipher Cipher, KdbxKdf Kdf, KdbxArgon2Variant? Variant)[] GetProfiles() =>
[
    ("AES-CBC/AES-KDF", KdbxOuterCipher.Aes, KdbxKdf.Aes, null),
    ("AES-CBC/Argon2d", KdbxOuterCipher.Aes, KdbxKdf.Argon2, KdbxArgon2Variant.Argon2d),
    ("AES-CBC/Argon2id", KdbxOuterCipher.Aes, KdbxKdf.Argon2, KdbxArgon2Variant.Argon2id),
    ("ChaCha20/AES-KDF", KdbxOuterCipher.ChaCha20, KdbxKdf.Aes, null),
    ("ChaCha20/Argon2d", KdbxOuterCipher.ChaCha20, KdbxKdf.Argon2, KdbxArgon2Variant.Argon2d),
    ("ChaCha20/Argon2id", KdbxOuterCipher.ChaCha20, KdbxKdf.Argon2, KdbxArgon2Variant.Argon2id),
];

static byte[] ReadFrame(Stream input, int ordinal)
{
    var ordinalByte = input.ReadByte();
    if (ordinalByte != ordinal) throw new InvalidDataException("Unexpected synthetic profile ordinal.");
    Span<byte> prefix = stackalloc byte[4];
    input.ReadExactly(prefix);
    var length = BinaryPrimitives.ReadUInt32LittleEndian(prefix);
    if (length is 0 or > MaxFrameBytes) throw new InvalidDataException("Synthetic KDBX frame is outside bounds.");
    var bytes = new byte[checked((int)length)];
    input.ReadExactly(bytes);
    return bytes;
}

static void Verify(byte[] bytes, int ordinal)
{
    var expected = GetProfiles()[ordinal];
    var stage = "version";
    try
    {
        var version = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(8, 4));
        if (version != 0x00040001u) throw new InvalidDataException("Expected KDBX 4.1.");
        stage = "load";
        using var source = new MemoryStream(bytes, writable: false);
        using var database = KdbxFile.LoadAsync(source, Marker.AsMemory()).GetAwaiter().GetResult();
        stage = "lookup";
        var group = database.Root.Groups.SingleOrDefault(item => item.Name == "synthetic-nested-group")
            ?? throw new InvalidDataException("Group missing.");
        stage = "global entry search";
        var entry = database.FindEntries(_ => true).SingleOrDefault()
            ?? throw new InvalidDataException("Entry missing.");
        stage = "entry parent";
        if (!group.Entries.Contains(entry)) throw new InvalidDataException("Entry is outside the expected group.");
        stage = "database name assertion";
        if (database.Meta.DatabaseName != "synthetic-kdbx-interop")
            throw new InvalidDataException("Database name differs.");
        stage = "username assertion";
        if (entry.UserName != "synthetic-user") throw new InvalidDataException("Username differs.");
        stage = "URL assertion";
        if (entry.Url != "https://synthetic.invalid/marker") throw new InvalidDataException("URL differs.");
        // GetProtected returns a borrow owned by the entry; deliberately do not dispose it.
        stage = "borrowed protected value";
        var password = entry.GetProtected("Password")
            ?? throw new InvalidDataException("Protected marker missing.");
        if (password.RevealText() != Marker) throw new InvalidDataException("Protected marker differs.");
        stage = "attachment assertion";
        stage = "attachment";
        var attachment = entry.Attachments.SingleOrDefault();
        if (attachment?.Name != "dummy-marker.bin" || attachment.Binary is null)
            throw new InvalidDataException("Attachment missing.");
        var attachmentBytes = new byte[attachment.Binary.Length];
        attachment.Binary.CopyTo(attachmentBytes);
        if (!attachmentBytes.AsSpan().SequenceEqual(new byte[] { 0x11, 0x80, 0x22, 0x00, 0x33 }))
            throw new InvalidDataException("Attachment differs.");
        stage = "profile assertion";
        stage = "profile";
        var settings = database.SourceWriteOptions ?? throw new InvalidDataException("KDF profile missing.");
        var argon = settings.Argon2;
        if (settings.Cipher != expected.Cipher || settings.Kdf != expected.Kdf ||
            settings.Compression != KdbxCompression.None ||
            (expected.Kdf == KdbxKdf.Aes && settings.AesKdfRounds != 8) ||
            (expected.Variant is null && argon is not null) ||
            (expected.Variant is not null &&
                (argon is null || argon.Variant != expected.Variant ||
                    argon.MemoryKiB != 1024 || argon.Iterations != 1 || argon.Parallelism != 1)))
            throw new InvalidDataException("Cipher or KDF differs.");
        stage = "title assertion";
        if (entry.Title != "synthetic-entry") throw new InvalidDataException("Title differs.");
    }
    catch (Exception error)
    {
        throw new InvalidDataException($"{stage}:{error.GetType().Name}");
    }
}

static int Run(string[] args)
{
    if (args.Length != 1) return 2;
    var profiles = GetProfiles();
    var failures = 0;
    using var input = File.OpenRead(args[0]);
    for (var ordinal = 0; ordinal < profiles.Length; ordinal++)
    {
        byte[]? bytes = null;
        try
        {
            bytes = ReadFrame(input, ordinal);
            Verify(bytes, ordinal);
            Console.WriteLine($"JS→.NET {profiles[ordinal].Name}: passed");
        }
        catch (Exception error)
        {
            Console.Error.WriteLine($"JS→.NET {profiles[ordinal].Name}: failed ({error.Message})");
            failures++;
        }
        finally
        {
            if (bytes is not null) Array.Clear(bytes);
        }
    }
    if (input.ReadByte() != -1) throw new InvalidDataException("Trailing synthetic frame bytes.");
    Console.WriteLine($"JS→.NET summary: {profiles.Length - failures}/6 passed, {failures} failed.");
    return failures == 0 ? 0 : 1;
}

return Run(args);
