using System.Runtime;

using Microsoft.Extensions.Hosting.Systemd;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Options;

using Raccoon.RdpProxy;
using Raccoon.RdpProxy.Diagnostics;
using Raccoon.RdpProxy.Helpers;
using Raccoon.RdpProxy.Server;
using Raccoon.RdpProxy.Settings;

using Serilog;
using Serilog.Settings.Configuration;

if (WindowsServiceHelpers.IsWindowsService() || SystemdHelpers.IsSystemdService())
{
    Directory.SetCurrentDirectory(AppContext.BaseDirectory);
}

if (args.Length > 0)
{
    switch (args[0])
    {
        case "--selftest":
            return SelfTestRunner.RunAll();
        case "--e2etest":
            return await E2ETest.RunAsync().ConfigureAwait(false);
        case "--make-cert" when args.Length >= 2:
            return MakeCert(args[1]);
        case "--credssp-probe" when args.Length >= 2:
            return await CredSspProbe.RunAsync(args).ConfigureAwait(false);
    }
}

var builder = Host.CreateApplicationBuilder(args);

// Service
builder.Services
    .AddWindowsService(static options => options.ServiceName = "Raccoon.RdpProxy")
    .AddSystemd();

// Logging
builder.Logging.ClearProviders();
builder.Services.AddSerilog(options =>
{
    options.ReadFrom.Configuration(
        builder.Configuration,
        new ConfigurationReaderOptions(typeof(ConsoleLoggerConfigurationExtensions).Assembly, typeof(FileLoggerConfigurationExtensions).Assembly));
});

// Options
builder.Services.AddSingleton<IValidateOptions<ProxySetting>, ProxySettingValidator>();
builder.Services.AddOptions<ProxySetting>()
    .Bind(builder.Configuration.GetSection(ProxySetting.SectionName))
    .ValidateOnStart();

// Service
builder.Services.AddHostedService<RdpProxyService>();

using var host = builder.Build();

var log = host.Services.GetRequiredService<ILogger<Program>>();
log.InfoServiceStart();
log.InfoServiceEnvironment(typeof(Program).Assembly.GetName().Version, Environment.Version, Environment.CurrentDirectory);
log.InfoServiceGC(GCSettings.IsServerGC, GCSettings.LatencyMode, GCSettings.LargeObjectHeapCompactionMode);

await host.RunAsync().ConfigureAwait(false);
return 0;

static int MakeCert(string pfxPath)
{
    try
    {
        using var cert = CertificateFactory.MakeFile(pfxPath, out var cerPath);
        Console.WriteLine($"PFX written: {pfxPath}");
        Console.WriteLine($"CER written: {cerPath}");
        Console.WriteLine($"Valid {cert.NotBefore:yyyy-MM-dd} - {cert.NotAfter:yyyy-MM-dd}");
        return 0;
    }
    catch (Exception e) when (e is IOException or System.Security.Cryptography.CryptographicException or UnauthorizedAccessException)
    {
        Console.Error.WriteLine($"Certificate error: {e.Message}");
        return 3;
    }
}
