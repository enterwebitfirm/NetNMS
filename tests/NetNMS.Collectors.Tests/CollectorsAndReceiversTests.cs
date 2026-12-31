using System.Text;
using NetNMS.Collectors;
using NetNMS.Receivers;
using NetNMS.Security;
using Xunit;

namespace NetNMS.Collectors.Tests;

public sealed class CollectorsAndReceiversTests
{
    [Fact]
    public void SyslogParser_ParsesValidRfc5424AndRejectsOversizedFrames()
    {
        var valid = Encoding.UTF8.GetBytes("<165>1 2026-12-31T19:00:00Z sw-core-01 NetNMS - - Link down on Gi1/0/1\n");
        Assert.True(SyslogParser.TryParseRfc5424(valid, out var parsed));
        Assert.NotNull(parsed);
        Assert.Equal(165, parsed.Priority);
        Assert.Equal("sw-core-01", parsed.Hostname);

        var oversized = new byte[SyslogParser.MaxMessageBytes + 1];
        Assert.False(SyslogParser.TryParseRfc5424(oversized, out _));
    }

    [Fact]
    public void SnmpPolicyValidator_ThrowsOnLegacySnmpWithoutWaiver()
    {
        var legacy = new SnmpProfilePolicy(SnmpVersion.V2c, SnmpSecurityLevel.NoAuthNoPriv, SnmpAuthAlgorithm.None, SnmpPrivAlgorithm.None);
        Assert.Throws<InvalidOperationException>(() =>
            SnmpPolicyValidator.EnsureCompliantOrThrow("10.0.0.99", legacy, DateTimeOffset.UtcNow));
    }
}
