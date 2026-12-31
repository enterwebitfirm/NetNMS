using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

namespace NetNMS.Security;

/// <summary>
/// Platform protector wrapping the 256-bit Master KEK (Windows DPAPI + optional CNG/TPM).
/// </summary>
public interface IMasterKeyProtector
{
    byte[] Protect(ReadOnlySpan<byte> plaintextKey);
    byte[] Unprotect(ReadOnlySpan<byte> protectedKey);
    string Mode { get; }
}

[SupportedOSPlatform("windows")]
public sealed class WindowsDpapiKeyProtector(byte[]? optionalEntropy = null) : IMasterKeyProtector
{
    private readonly byte[] _entropy = optionalEntropy is null
        ? Encoding.UTF8.GetBytes("Enterweb.NetNMS.MasterKEK.v1")
        : [.. optionalEntropy];

    public string Mode => "DPAPI-LocalMachine";

    public byte[] Protect(ReadOnlySpan<byte> plaintextKey)
        => ProtectedData.Protect(plaintextKey.ToArray(), _entropy, DataProtectionScope.LocalMachine);

    public byte[] Unprotect(ReadOnlySpan<byte> protectedKey)
        => ProtectedData.Unprotect(protectedKey.ToArray(), _entropy, DataProtectionScope.LocalMachine);
}

public sealed record EncryptedSecretEnvelope(
    Guid SecretId,
    string Kind,
    int Version,
    byte[] WrappedDek,
    byte[] DekNonce,
    byte[] DekTag,
    byte[] Ciphertext,
    byte[] DataNonce,
    byte[] DataTag);

/// <summary>
/// AES-256-GCM envelope encryption vault with AAD binding and zeroed transient buffers.
/// Never stores or logs plaintext secrets.
/// </summary>
public sealed class AesGcmSecretsVault : IDisposable
{
    private const int KeySizeBytes = 32;
    private const int NonceSizeBytes = 12;
    private const int TagSizeBytes = 16;

    private readonly byte[] _masterKek;
    private bool _disposed;

    public AesGcmSecretsVault(ReadOnlySpan<byte> masterKek)
    {
        if (masterKek.Length != KeySizeBytes)
        {
            throw new ArgumentException("Master KEK must be exactly 256 bits (32 bytes).", nameof(masterKek));
        }

        _masterKek = masterKek.ToArray();
    }

    public static byte[] GenerateMasterKey() => RandomNumberGenerator.GetBytes(KeySizeBytes);

    public EncryptedSecretEnvelope Encrypt(Guid secretId, string kind, int version, ReadOnlySpan<byte> plaintext)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(kind);

        var dek = RandomNumberGenerator.GetBytes(KeySizeBytes);
        var dekNonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
        var dekTag = new byte[TagSizeBytes];
        var wrappedDek = new byte[KeySizeBytes];

        var dataNonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
        var dataTag = new byte[TagSizeBytes];
        var ciphertext = new byte[plaintext.Length];
        var aad = BuildAad(secretId, kind, version);

        try
        {
            using (var kekCipher = new AesGcm(_masterKek, TagSizeBytes))
            {
                kekCipher.Encrypt(dekNonce, dek, wrappedDek, dekTag, aad);
            }

            using (var dekCipher = new AesGcm(dek, TagSizeBytes))
            {
                dekCipher.Encrypt(dataNonce, plaintext, ciphertext, dataTag, aad);
            }

            return new EncryptedSecretEnvelope(
                secretId, kind, version, wrappedDek, dekNonce, dekTag, ciphertext, dataNonce, dataTag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    public byte[] Decrypt(EncryptedSecretEnvelope envelope)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(envelope);

        var dek = new byte[KeySizeBytes];
        var plaintext = new byte[envelope.Ciphertext.Length];
        var aad = BuildAad(envelope.SecretId, envelope.Kind, envelope.Version);

        try
        {
            using (var kekCipher = new AesGcm(_masterKek, TagSizeBytes))
            {
                kekCipher.Decrypt(envelope.DekNonce, envelope.WrappedDek, envelope.DekTag, dek, aad);
            }

            using (var dekCipher = new AesGcm(dek, TagSizeBytes))
            {
                dekCipher.Decrypt(envelope.DataNonce, envelope.Ciphertext, envelope.DataTag, plaintext, aad);
            }

            return plaintext;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    private static byte[] BuildAad(Guid secretId, string kind, int version)
        => Encoding.UTF8.GetBytes($"netnms-secret-v1|{secretId:D}|{kind}|{version}");

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(_masterKek);
        _disposed = true;
    }
}
