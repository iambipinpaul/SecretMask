using System.Security.Cryptography;
using System.Text.Json;

namespace SecretMask;

// One bounded, authenticated snapshot per private gateway identity. Contains
// routing metadata and fingerprints only, never prompts or handoff payloads.
internal sealed class HandoffStore(GatewayState gateway)
{
    const int MaxBytes = 4 * 1024 * 1024;
    const int Nonce = 12, Tag = 16, Header = Nonce + Tag;
    readonly string path = Path.Combine(gateway.DirectoryPath, "handoffs-v1.bin");

    static bool Unavailable(Exception ex) => ex is IOException or UnauthorizedAccessException
        or InvalidDataException or CryptographicException or JsonException or NotSupportedException;

    internal AgentHandoffs.Saved[] Load()
    {
        try
        {
            GatewayState.CheckPath(gateway.DirectoryPath);
            if (!File.Exists(path)) return [];
            GatewayState.CheckPath(path);
            using var stream = File.OpenRead(path);
            long length = stream.Length;
            if (length is <= Header or > MaxBytes) return [];
            var bytes = new byte[(int)length];
            stream.ReadExactly(bytes);
            if (stream.ReadByte() != -1) return [];
            var plain = new byte[bytes.Length - Header];
            try
            {
                using var cipher = gateway.ReceiptCipher();
                cipher.Decrypt(bytes.AsSpan(0, Nonce), bytes.AsSpan(Header), bytes.AsSpan(Nonce, Tag), plain);
                return JsonSerializer.Deserialize(plain, GatewayJson.Default.SavedArray) ?? [];
            }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
        catch (Exception ex) when (Unavailable(ex))
        {
            Console.Error.WriteLine("No previous handoff receipts could be verified. Starting with none.");
            return [];
        }
    }

    internal void Save(AgentHandoffs.Saved[] entries)
    {
        try
        {
            GatewayState.CheckPath(gateway.DirectoryPath);
            if (File.Exists(path)) GatewayState.CheckPath(path);
            var plain = JsonSerializer.SerializeToUtf8Bytes(entries, GatewayJson.Default.SavedArray);
            var bytes = new byte[Header + plain.Length];
            try
            {
                if (bytes.Length > MaxBytes) throw new InvalidDataException();
                RandomNumberGenerator.Fill(bytes.AsSpan(0, Nonce));
                using var cipher = gateway.ReceiptCipher();
                cipher.Encrypt(bytes.AsSpan(0, Nonce), plain, bytes.AsSpan(Header), bytes.AsSpan(Nonce, Tag));
            }
            finally { CryptographicOperations.ZeroMemory(plain); }

            string temp = path + "." + Path.GetRandomFileName();
            var options = new FileStreamOptions { Access = FileAccess.Write, Mode = FileMode.CreateNew, Share = FileShare.None };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            var file = new FileStream(temp, options);
            try
            {
                using (file)
                {
                    file.Write(bytes);
                    file.Flush(flushToDisk: true);
                }
                File.Move(temp, path, overwrite: true);
            }
            finally { File.Delete(temp); }
        }
        catch (Exception ex) when (Unavailable(ex))
        {
            Console.Error.WriteLine("Could not save handoff receipts. New handoffs are verified in memory only.");
        }
    }
}
