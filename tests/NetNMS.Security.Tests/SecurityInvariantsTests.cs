using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;
using NetNMS.AIOps;
using NetNMS.Core;
using NetNMS.Notifications;
using NetNMS.Security;
using NetNMS.Storage;
using Xunit;

namespace NetNMS.Security.Tests;

public sealed class SecurityInvariantsTests
{
    [Fact]
    public void SecretsVault_RoundTripsAndDetectsAadTampering()
    {
        var kek = AesGcmSecretsVault.GenerateMasterKey();
        using var vault = new AesGcmSecretsVault(kek);
        var secretId = Guid.NewGuid();
        var secretBytes = Encoding.UTF8.GetBytes("synthetic-test-snmpv3-authpriv-passphrase");

        var envelope = vault.Encrypt(secretId, "snmpv3-auth", 1, secretBytes);
        Assert.NotEqual(secretBytes, envelope.Ciphertext);

        var decrypted = vault.Decrypt(envelope);
        Assert.Equal(secretBytes, decrypted);

        // Tamper with version (bound via AAD) -> decryption must fail.
        var tampered = envelope with { Version = 2 };
        Assert.ThrowsAny<CryptographicException>(() => vault.Decrypt(tampered));
    }

    [Fact]
    public void AuditChain_ValidatesIntactChainAndDetectsTampering()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        using var chain = new AuditChain(key);
        var now = DateTimeOffset.UtcNow;

        var r1 = chain.CreateRecord(1, now, "admin", "127.0.0.1", "s1", "node.create", "n1", "ok", "{}", AuditChain.GenesisHmac);
        var r2 = chain.CreateRecord(2, now.AddSeconds(1), "admin", "127.0.0.1", "s1", "secret.rotate", "sec1", "ok", "{}", r1.EntryHmac);

        Assert.True(chain.Verify([r1, r2]).IsValid);

        var modified = r2 with { Target = "sec2" };
        var result = chain.Verify([r1, modified]);
        Assert.False(result.IsValid);
        Assert.Equal(2, result.FailedSequence);

        // Sequence gap detection
        var gap = chain.Verify([r2]);
        Assert.False(gap.IsValid);
    }

    [Fact]
    public void RbacPolicy_EnforcesLeastPrivilegeAndStepUpMfa()
    {
        var now = DateTimeOffset.UtcNow;
        var viewer = new AuthContext("u1", new HashSet<NetNmsRole> { NetNmsRole.Viewer }, now);
        var adminFresh = new AuthContext("u2", new HashSet<NetNmsRole> { NetNmsRole.Admin }, now.AddMinutes(-2));
        var adminStale = new AuthContext("u3", new HashSet<NetNmsRole> { NetNmsRole.Admin }, now.AddMinutes(-10));
        var breakGlass = new AuthContext("u4", new HashSet<NetNmsRole> { NetNmsRole.BreakGlass }, now);

        Assert.True(RbacPolicy.IsAuthorized(viewer, RbacAction.TelemetryRead, now));
        Assert.False(RbacPolicy.IsAuthorized(viewer, RbacAction.SecretsManage, now));
        Assert.False(RbacPolicy.IsAuthorized(adminStale, RbacAction.SecretsManage, now));
        Assert.True(RbacPolicy.IsAuthorized(adminFresh, RbacAction.SecretsManage, now));
        Assert.False(RbacPolicy.IsAuthorized(adminFresh, RbacAction.SnmpLegacyWaiverIssue, now));
        Assert.True(RbacPolicy.IsAuthorized(breakGlass, RbacAction.SnmpLegacyWaiverIssue, now));
        Assert.False(RbacPolicy.IsAuthorized(null, RbacAction.TelemetryRead, now));
    }

    [Fact]
    public void SnmpSecurityPolicy_RequiresAuthPrivSha256AesAndSupportsTimeBoxedWaiver()
    {
        var now = DateTimeOffset.UtcNow;
        var compliant = new SnmpProfilePolicy(SnmpVersion.V3, SnmpSecurityLevel.AuthPriv, SnmpAuthAlgorithm.Sha256, SnmpPrivAlgorithm.Aes128);
        var weakAuth = new SnmpProfilePolicy(SnmpVersion.V3, SnmpSecurityLevel.AuthPriv, SnmpAuthAlgorithm.Sha1, SnmpPrivAlgorithm.Aes128);
        var noPriv = new SnmpProfilePolicy(SnmpVersion.V3, SnmpSecurityLevel.AuthNoPriv, SnmpAuthAlgorithm.Sha256, SnmpPrivAlgorithm.None);
        var legacy = new SnmpProfilePolicy(SnmpVersion.V2c, SnmpSecurityLevel.NoAuthNoPriv, SnmpAuthAlgorithm.None, SnmpPrivAlgorithm.None);

        Assert.True(SnmpSecurityPolicy.Validate("10.0.0.1", compliant, now).Allowed);
        Assert.False(SnmpSecurityPolicy.Validate("10.0.0.1", weakAuth, now).Allowed);
        Assert.False(SnmpSecurityPolicy.Validate("10.0.0.1", noPriv, now).Allowed);
        Assert.False(SnmpSecurityPolicy.Validate("10.0.0.1", legacy, now).Allowed);

        var activeWaiver = new SnmpLegacyWaiver("10.0.0.1", now.AddDays(7), "breakglass-1");
        Assert.True(SnmpSecurityPolicy.Validate("10.0.0.1", legacy, now, activeWaiver).Allowed);
        Assert.False(SnmpSecurityPolicy.Validate("10.0.0.2", legacy, now, activeWaiver).Allowed);

        var expiredWaiver = new SnmpLegacyWaiver("10.0.0.1", now.AddMinutes(-1), "breakglass-1");
        Assert.False(SnmpSecurityPolicy.Validate("10.0.0.1", legacy, now, expiredWaiver).Allowed);
    }

    [Fact]
    public void SsrfGuard_BlocksCloudMetadataLoopbackAndPrivateByDefault()
    {
        Assert.False(SsrfGuard.IsSafeAddress(IPAddress.Parse("169.254.169.254"), allowLoopback: true, allowPrivateNetworks: true));
        Assert.False(SsrfGuard.IsSafeAddress(IPAddress.Parse("127.0.0.1")));
        Assert.True(SsrfGuard.IsSafeAddress(IPAddress.Parse("127.0.0.1"), allowLoopback: true));
        Assert.False(SsrfGuard.IsSafeAddress(IPAddress.Parse("10.10.0.5")));
        Assert.True(SsrfGuard.IsSafeAddress(IPAddress.Parse("10.10.0.5"), allowPrivateNetworks: true));
        Assert.False(SsrfGuard.IsSafeHttpUri(new Uri("http://example.com/hook"), requireHttps: true));
        Assert.True(SsrfGuard.IsSafeHttpUri(new Uri("https://hooks.example.com/netnms"), requireHttps: true));
        Assert.False(SsrfGuard.IsSafeHttpUri(new Uri("https://user:pass@example.com/hook"), requireHttps: true));
    }

    [Fact]
    public void SecretRedactionProxy_StripsTokensPasswordsAndPrivateKeys()
    {
        var input = "error authKey=mySuperSecret123 Bearer abcdefgh12345678 sk-1234567890abcdef1234";
        var redacted = SecretRedactionProxy.Redact(input);

        Assert.DoesNotContain("mySuperSecret123", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("abcdefgh12345678", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("sk-1234567890abcdef1234", redacted, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_SECRET]", redacted, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_TOKEN]", redacted, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_API_KEY]", redacted, StringComparison.Ordinal);
    }

    [Fact]
    public void WebhookSigner_ComputesAndVerifiesHmacSignature()
    {
        var secret = RandomNumberGenerator.GetBytes(32);
        var payload = Encoding.UTF8.GetBytes("""{"event":"incident.opened"}""");
        var header = WebhookSigner.ComputeHeaderValue(secret, payload);

        Assert.True(WebhookSigner.VerifyHeaderValue(secret, payload, header));
        Assert.False(WebhookSigner.VerifyHeaderValue(secret, Encoding.UTF8.GetBytes("{}"), header));
    }

    [Fact]
    public async Task SqliteStorageProvider_ParameterizedQueriesAndImmutableAuditTriggers()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"netnms-test-{Guid.NewGuid():N}.db");
        try
        {
            var connStr = $"Data Source={tempDb}";
            await using var storage = new SqliteStorageProvider(connStr);
            await storage.InitializeAsync();

            var node = new NetworkNode(Guid.NewGuid(), "sw-core-01'; DROP TABLE nodes;--", "10.0.0.1", NodeStatus.Healthy);
            await storage.UpsertNodeAsync(node);
            var loaded = await storage.GetNodeAsync(node.Id);
            Assert.NotNull(loaded);
            Assert.Equal(node.Hostname, loaded.Hostname);

            using var chain = new AuditChain(RandomNumberGenerator.GetBytes(32));
            var rec = chain.CreateRecord(1, DateTimeOffset.UtcNow, "admin", "127.0.0.1", "s1", "node.create", node.Id.ToString("D"), "ok", "{}", AuditChain.GenesisHmac);
            await storage.AppendAuditRecordAsync(rec);

            var audits = await storage.ListAuditRecordsAsync();
            Assert.True(chain.Verify(audits).IsValid);

            // Direct UPDATE on audit_events must be aborted by SQLite trigger.
            await using var rawConn = new SqliteConnection(connStr);
            await rawConn.OpenAsync();
            await using var updateCmd = rawConn.CreateCommand();
            updateCmd.CommandText = "UPDATE audit_events SET outcome = 'tampered' WHERE seq = 1;";
            await Assert.ThrowsAsync<SqliteException>(() => updateCmd.ExecuteNonQueryAsync());
        }
        finally
        {
            if (File.Exists(tempDb))
            {
                File.Delete(tempDb);
            }

            if (File.Exists(tempDb + "-wal"))
            {
                File.Delete(tempDb + "-wal");
            }

            if (File.Exists(tempDb + "-shm"))
            {
                File.Delete(tempDb + "-shm");
            }
        }
    }
}
