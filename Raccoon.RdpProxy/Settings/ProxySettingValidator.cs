namespace Raccoon.RdpProxy.Settings;

using System.Net;

using Microsoft.Extensions.Options;

using Raccoon.RdpProxy.Security;

internal sealed class ProxySettingValidator : IValidateOptions<ProxySetting>
{
    public ValidateOptionsResult Validate(string? name, ProxySetting options)
    {
        var failures = new List<string>();
        if (!IPAddress.TryParse(options.Listen, out _))
        {
            failures.Add("Proxy:Listen must be a valid IP address.");
        }
        if ((options.HandshakeTimeoutSeconds <= 0) || (options.MaxConcurrentConnections <= 0))
        {
            failures.Add("Proxy:HandshakeTimeoutSeconds and Proxy:MaxConcurrentConnections must be positive.");
        }

        ValidateSource(options.Source, "Proxy:Source", failures);
        ValidateAllow(options.Allow, "Proxy:Allow", failures);
        ValidateHash(options.Credentials, "Proxy:Credentials", failures);
        ValidateHash(options.NlaCredentials, "Proxy:NlaCredentials", failures);

        if (!String.Equals(options.CredsspImpl, "handroll", StringComparison.OrdinalIgnoreCase) &&
            !String.Equals(options.CredsspImpl, "negotiate", StringComparison.OrdinalIgnoreCase))
        {
            failures.Add("Proxy:CredsspImpl must be handroll or negotiate.");
        }

        if (options.Maps.Length == 0)
        {
            failures.Add("Proxy:Maps must contain at least one entry.");
        }
        else
        {
            for (var i = 0; i < options.Maps.Length; i++)
            {
                var map = options.Maps[i];
                var path = $"Proxy:Maps:{i}";
                if (!IPAddress.TryParse(map.Host, out _))
                {
                    failures.Add($"{path}:Host must be a valid IP address.");
                }
                if (map.ListenPort is < 1 or > 65535)
                {
                    failures.Add($"{path}:ListenPort must be between 1 and 65535.");
                }
                if (map.Port is < 1 or > 65535)
                {
                    failures.Add($"{path}:Port must be between 1 and 65535.");
                }
                ValidateSource(map.Source, $"{path}:Source", failures);
                if (map.Allow is not null)
                {
                    ValidateAllow(map.Allow, $"{path}:Allow", failures);
                }
                ValidateHash(map.Credentials, $"{path}:Credentials", failures);
                ValidateHash(map.NlaCredentials, $"{path}:NlaCredentials", failures);
            }
        }
        return failures.Count > 0 ? ValidateOptionsResult.Fail(failures) : ValidateOptionsResult.Success;
    }

    private static void ValidateSource(string? source, string path, List<string> failures)
    {
        if ((source is not null) && !IPAddress.TryParse(source, out _))
        {
            failures.Add($"{path} must be a valid IP address.");
        }
    }

    private static void ValidateHash(CredentialSetting? credential, string path, List<string> failures)
    {
        if ((credential?.NtHash is { } hash) &&
            ((hash.Length != 32) || hash.Any(static value => !Char.IsAsciiHexDigit(value))))
        {
            failures.Add($"{path}:NtHash must contain exactly 32 hexadecimal characters.");
        }
    }

    private static void ValidateAllow(string[]? entries, string path, List<string> failures)
    {
        if ((entries is null) || entries.Contains(null))
        {
            failures.Add($"{path} must contain valid IP addresses or CIDR ranges.");
            return;
        }
        try
        {
            IpAcl.Parse(entries);
        }
        catch (ArgumentException)
        {
            failures.Add($"{path} must contain valid IP addresses or CIDR ranges.");
        }
    }
}
