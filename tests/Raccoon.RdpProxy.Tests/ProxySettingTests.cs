namespace Raccoon.RdpProxy.Tests;

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

using Raccoon.RdpProxy.Settings;

using Xunit;

public sealed class ProxySettingTests
{
    [Theory]
    [InlineData("listen")]
    [InlineData("no-maps")]
    [InlineData("null-map")]
    [InlineData("listen-port")]
    [InlineData("target-port")]
    [InlineData("null-allow")]
    [InlineData("host")]
    [InlineData("source")]
    [InlineData("map-source")]
    [InlineData("allow")]
    [InlineData("map-allow")]
    [InlineData("hash-length")]
    [InlineData("hash-hex")]
    [InlineData("hash-empty")]
    [InlineData("nla-hash")]
    [InlineData("map-hash")]
    [InlineData("map-nla-hash")]
    [InlineData("implementation")]
    public void InvalidValuesAreRejected(string scenario)
    {
        var setting = CreateSetting();
        switch (scenario)
        {
            case "listen": setting.Listen = "bad"; break;
            case "no-maps": setting.Maps = []; break;
            case "null-map": setting.Maps = [null!]; break;
            case "listen-port": setting.Maps[0].ListenPort = 0; break;
            case "target-port": setting.Maps[0].Port = 0; break;
            case "null-allow": setting.Allow = null!; break;
            case "host": setting.Maps[0].Host = "localhost"; break;
            case "source": setting.Source = "not-ip"; break;
            case "map-source": setting.Maps[0].Source = "not-ip"; break;
            case "allow": setting.Allow = ["127.0.0.1/33"]; break;
            case "map-allow": setting.Maps[0].Allow = ["bad"]; break;
            case "hash-length": setting.Credentials.NtHash = "AA"; break;
            case "hash-hex": setting.Credentials.NtHash = new string('G', 32); break;
            case "hash-empty": setting.Credentials.NtHash = string.Empty; break;
            case "nla-hash": setting.NlaCredentials = new() { NtHash = "bad" }; break;
            case "map-hash": setting.Maps[0].Credentials = new() { NtHash = "bad" }; break;
            case "map-nla-hash": setting.Maps[0].NlaCredentials = new() { NtHash = "bad" }; break;
            case "implementation": setting.CredsspImpl = "negotate"; break;
        }

        var result = new ProxySettingValidator().Validate(Options.DefaultName, setting);

        Assert.True(result.Failed);
        Assert.All(result.Failures, static failure => Assert.StartsWith("Proxy:", failure, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("127.0.0.1", "handroll")]
    [InlineData("::1", "negotiate")]
    [InlineData("192.0.2.1", "HANDROLL")]
    public void ValidSettingsAreAccepted(string address, string implementation)
    {
        var setting = CreateSetting();
        setting.Maps[0].Host = address;
        setting.Source = address;
        setting.CredsspImpl = implementation;
        setting.Credentials.NtHash = "0123456789ABCDEF0123456789abcdef";
        setting.Allow = ["127.0.0.0/8", "::1/128"];
        Assert.True(new ProxySettingValidator().Validate(Options.DefaultName, setting).Succeeded);
    }

    [Fact]
    public async Task InvalidHostStopsHostStartup()
    {
        var builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Proxy:Maps:0:Host"] = "localhost",
            ["Proxy:Maps:0:ListenPort"] = "3389"
        });
        builder.Services.AddSingleton<IValidateOptions<ProxySetting>, ProxySettingValidator>();
        builder.Services.AddOptions<ProxySetting>().Bind(builder.Configuration.GetSection(ProxySetting.SectionName)).ValidateOnStart();
        using var host = builder.Build();

        await Assert.ThrowsAsync<OptionsValidationException>(() => host.StartAsync(TestContext.Current.CancellationToken));
    }

    private static ProxySetting CreateSetting() =>
        new() { Maps = [new MapSetting { Host = "127.0.0.1", ListenPort = 3389 }] };
}
