namespace Raccoon.RdpProxy.Server;

using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

using Microsoft.Extensions.Options;

using Raccoon.RdpProxy.Credssp;
using Raccoon.RdpProxy.Helpers;
using Raccoon.RdpProxy.Protocol;
using Raccoon.RdpProxy.Security;
using Raccoon.RdpProxy.Settings;

// Core of the RDP relay. Opens a listener per map, terminates TLS on both legs, and rewrites clientAddress and friends
internal sealed class RdpProxyService : BackgroundService
{
    private const int MaxFrame = 64 * 1024;

    private readonly ProxySetting settings;
    private readonly ILogger<RdpProxyService> logger;

    private readonly List<TcpListener> listeners = [];

    private X509Certificate2? certificate;

    private int connectionCount;

    public RdpProxyService(IOptions<ProxySetting> settings, ILogger<RdpProxyService> logger)
    {
        this.settings = settings.Value;
        this.logger = logger;
    }

    public override void Dispose()
    {
        foreach (var listener in listeners)
        {
            listener.Dispose();
        }

        certificate?.Dispose();
        base.Dispose();
    }

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        foreach (var map in settings.Maps)
        {
            var listener = new TcpListener(IPAddress.Parse(settings.Listen), map.ListenPort);
            listeners.Add(listener);
            try
            {
                listener.Start();
            }
            catch (SocketException e)
            {
                logger.ErrorListenFailed(map.ListenPort, e);
                throw;
            }
        }

        return base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var cert = CertificateFactory.LoadOrCreate(settings.Cert, settings.CertPassword, out var certResult);
        certificate = cert;
        if (certResult.Path is not null)
        {
            if (certResult.Created)
            {
                logger.InfoCertificateCreated(certResult.Path);
            }
            else
            {
                logger.InfoCertificateLoaded(certResult.Path);
            }
        }

        logger.InfoCertificate(cert.Subject, cert.NotAfter);

        var tasks = new List<Task>();
        for (var i = 0; i < settings.Maps.Length; i++)
        {
            var map = settings.Maps[i];
            var cred = map.Credentials ?? settings.Credentials;
            var allow = map.Allow ?? settings.Allow;
            logger.InfoMap(
                settings.Listen,
                map.ListenPort,
                map.Host,
                map.Port,
                map.Source ?? settings.Source ?? "(default)",
                map.ClientAddress ?? settings.ClientAddress,
                cred.Domain,
                cred.User,
                DescribeAuth(map.AutoLogon ?? settings.AutoLogon, cred, ResolveNlaCredential(map, cred)),
                allow.Length == 0 ? "(all)" : String.Join(",", allow));
            tasks.Add(RunListenerAsync(listeners[i], map, cert, stoppingToken));
        }

        try
        {
            await Task.WhenAll(tasks).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // stopping
        }
    }

    private static void ConfigureSocket(Socket s)
    {
        try
        {
            s.NoDelay = true;
            s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
            s.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 30);
            s.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 10);
            s.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, 5);
        }
        catch (SocketException)
        {
            // Ignore platform differences
        }
    }

    private static bool IsExpectedConnectionError(Exception ex) =>
        ex is IOException or SocketException or AuthenticationException or InvalidDataException
            or FormatException or ObjectDisposedException or NotSupportedException;

    private static string DescribeAuth(bool autoLogon, CredentialSetting cred, CredentialSetting nlaCred)
    {
        var split = !ReferenceEquals(nlaCred, cred);
        var hasCredential = !String.IsNullOrEmpty(cred.Password) || !String.IsNullOrEmpty(cred.NtHash);
        var parts = new List<string>(2);
        if (split || (hasCredential && !autoLogon))
        {
            parts.Add(split ? $"credssp(nla={nlaCred.Domain}\\{nlaCred.User})" : "credssp");
        }

        if (autoLogon && !String.IsNullOrEmpty(cred.Password))
        {
            parts.Add("autologon");
        }

        return parts.Count == 0 ? "none" : String.Join("+", parts);
    }

    // The CredSSP/NLA handshake identity. Falls back to the delivered credentials unless
    // NlaCredentials is configured with a usable secret
    private CredentialSetting ResolveNlaCredential(MapSetting map, CredentialSetting cred)
    {
        var configured = map.NlaCredentials ?? settings.NlaCredentials;
        if (configured is null)
        {
            return cred;
        }

        if (String.IsNullOrEmpty(configured.Password) && String.IsNullOrEmpty(configured.NtHash))
        {
            return cred;
        }

        return configured;
    }

    private async Task RunListenerAsync(TcpListener listener, MapSetting map, X509Certificate2 cert, CancellationToken ct)
    {
        var acl = IpAcl.Parse(map.Allow ?? settings.Allow);

        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (SocketException e)
            {
                logger.ErrorAcceptFailed(map.ListenPort, e);
                await Task.Delay(250, ct).ConfigureAwait(false);
                continue;
            }

            if (Interlocked.Increment(ref connectionCount) > settings.MaxConcurrentConnections)
            {
                logger.WarnConnectionLimit(map.ListenPort, settings.MaxConcurrentConnections);
                Interlocked.Decrement(ref connectionCount);
                client.Dispose();
                continue;
            }

            _ = RunConnectionAsync(client, map, cert, acl, ct);
        }
    }

    private async Task RunConnectionAsync(TcpClient client, MapSetting map, X509Certificate2 cert, IpAcl acl, CancellationToken ct)
    {
        try
        {
            await HandleConnectionAsync(client, map, cert, acl, ct).ConfigureAwait(false);
        }
        finally
        {
            Interlocked.Decrement(ref connectionCount);
        }
    }

    private async Task HandleConnectionAsync(TcpClient client, MapSetting map, X509Certificate2 cert, IpAcl acl, CancellationToken ct)
    {
        var peer = client.Client.RemoteEndPoint?.ToString() ?? "?";
        var dest = $"{map.Host}:{map.Port}";
        var clientIp = (client.Client.RemoteEndPoint as IPEndPoint)?.Address;

        var source = map.Source ?? settings.Source;
        var clientAddress = map.ClientAddress ?? settings.ClientAddress;
        var clientName = map.ClientName ?? settings.ClientName;
        var maskClientInfo = map.MaskClientInfo ?? settings.MaskClientInfo;
        var cred = map.Credentials ?? settings.Credentials;
        var nlaCred = ResolveNlaCredential(map, cred);
        var hasCredential = !String.IsNullOrEmpty(cred.Password) || !String.IsNullOrEmpty(cred.NtHash);
        var autoLogon = map.AutoLogon ?? settings.AutoLogon;

        // A split NLA identity always needs CredSSP: it is what gets past the NLA gate.
        // AutoLogon then still delivers Credentials through the Client Info PDU
        var nlaSplit = !ReferenceEquals(nlaCred, cred);
        var useCredSsp = nlaSplit || (hasCredential && !autoLogon);
        var autoLogonCredential = autoLogon && !String.IsNullOrEmpty(cred.Password)
            ? new AutoLogonCredential(cred.Domain, cred.User, cred.Password)
            : (AutoLogonCredential?)null;

        using (client)
        {
            if (!acl.IsAllowed(clientIp))
            {
                logger.InfoConnectionRejected(peer);
                return;
            }

            if (autoLogon && hasCredential && (autoLogonCredential is null))
            {
                logger.WarnAutoLogonNoPassword(peer, dest);
            }

            if (((map.NlaCredentials ?? settings.NlaCredentials) is { } nlaConfigured) &&
                !ReferenceEquals(nlaCred, nlaConfigured))
            {
                logger.WarnNlaCredentialsNoSecret(peer, dest);
            }

            ConfigureSocket(client.Client);
            TcpClient? backend = null;
            try
            {
                using var handshake = CancellationTokenSource.CreateLinkedTokenSource(ct);
                handshake.CancelAfter(TimeSpan.FromSeconds(settings.HandshakeTimeoutSeconds));
                var handshakeToken = handshake.Token;

                var cs = client.GetStream();

                var cr = await StreamHelper.ReadTpktAsync(cs, handshakeToken).ConfigureAwait(false);
                if (cr is null)
                {
                    return;
                }

                var requested = RdpNegotiation.ParseRequestedProtocols(cr);
                logger.DebugConnectionRequest(peer, requested);

                var address = IPAddress.Parse(map.Host);
                backend = new TcpClient(address.AddressFamily);
                ConfigureSocket(backend.Client);
                if (source is not null)
                {
                    backend.Client.Bind(new IPEndPoint(IPAddress.Parse(source), 0));
                }

                using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(handshakeToken))
                {
                    connectCts.CancelAfter(TimeSpan.FromSeconds(10));
                    await backend.Client.ConnectAsync(address, map.Port, connectCts.Token).ConfigureAwait(false);
                }

                var bs = backend.GetStream();

                var backendReq = useCredSsp ? (RdpConstants.ProtocolHybrid | RdpConstants.ProtocolSsl) : RdpConstants.ProtocolSsl;
                await bs.WriteAsync(RdpNegotiation.BuildConnectionRequest(backendReq), handshakeToken).ConfigureAwait(false);

                var cc = await StreamHelper.ReadTpktAsync(bs, handshakeToken).ConfigureAwait(false);
                if (cc is null)
                {
                    logger.WarnNoConnectionConfirm(peer, dest);
                    return;
                }

                uint selected;
                try
                {
                    selected = RdpNegotiation.ParseConnectionConfirm(cc);
                }
                catch (RdpNegFailureException nf)
                {
                    logger.WarnTargetRejected(peer, dest, nf.Message);
                    return;
                }

                if (selected is not (RdpConstants.ProtocolSsl or RdpConstants.ProtocolHybrid))
                {
                    logger.WarnUnsupportedProtocol(peer, dest, selected);
                    return;
                }

                if ((selected == RdpConstants.ProtocolHybrid) && !useCredSsp)
                {
                    logger.WarnNlaRequiredNoCredentials(peer, dest);
                    return;
                }

                await cs.WriteAsync(RdpNegotiation.BuildConnectionConfirm(RdpConstants.ProtocolSsl, 0), handshakeToken).ConfigureAwait(false);

                await using var sslClient = new SslStream(cs, leaveInnerStreamOpen: false);
                await using var sslBackend = new SslStream(bs, leaveInnerStreamOpen: false, userCertificateValidationCallback: static (_, _, _, _) => true);
                var serverOpts = new SslServerAuthenticationOptions
                {
                    ServerCertificate = cert,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.None
                };
                var clientOpts = new SslClientAuthenticationOptions
                {
                    TargetHost = map.Host,
                    EnabledSslProtocols = SslProtocols.None
                };
                await Task.WhenAll(
                    sslClient.AuthenticateAsServerAsync(serverOpts, handshakeToken),
                    sslBackend.AuthenticateAsClientAsync(clientOpts, handshakeToken)).ConfigureAwait(false);
                logger.DebugTlsEstablished(peer, sslClient.SslProtocol, sslBackend.SslProtocol);

                if (selected == RdpConstants.ProtocolHybrid)
                {
                    if (sslBackend.RemoteCertificate is not X509Certificate2 srvCert)
                    {
                        logger.WarnBackendCertificateMissing(peer);
                        return;
                    }

                    var spki = CredSspKey.FromCertificate(srvCert);
                    var spn = $"TERMSRV/{map.Host}";
                    var auth = CredSspAuthFactory.Create(settings.CredsspImpl, nlaCred.Domain, nlaCred.User, nlaCred.Password, nlaCred.NtHash, spn);
                    try
                    {
                        // The NLA handshake identity and the delegated TSCredentials may differ
                        var credssp = new CredSspClient(auth, spki, spn, cred.Domain, cred.User, cred.Password);
                        await credssp.RunAsync(sslBackend, m => logger.DebugCredSspStep(peer, m), handshakeToken).ConfigureAwait(false);
                    }
                    catch (Exception e) when (IsExpectedConnectionError(e))
                    {
                        logger.WarnCredSspFailed(peer, dest, settings.CredsspImpl, ExceptionHelper.FullMessage(e));
                        return;
                    }
                    finally
                    {
                        (auth as IDisposable)?.Dispose();
                    }

                    if (ReferenceEquals(nlaCred, cred))
                    {
                        logger.DebugCredSspAuthenticated(peer, cred.Domain, cred.User, settings.CredsspImpl);
                    }
                    else
                    {
                        logger.DebugCredSspAuthenticatedSplit(peer, nlaCred.Domain, nlaCred.User, cred.Domain, cred.User, settings.CredsspImpl);
                    }
                }

                await RelayAsync(peer, sslClient, sslBackend, clientAddress, clientName, maskClientInfo, autoLogonCredential, selected, requested, backendReq, ct).ConfigureAwait(false);
                logger.DebugDisconnected(peer, dest);
            }
            catch (OperationCanceledException)
            {
                // stopping / peer closed
                if (!ct.IsCancellationRequested)
                {
                    logger.WarnHandshakeTimeout(peer, dest);
                }
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                logger.WarnConnectionError(peer, dest, ExceptionHelper.FullMessage(e));
            }
            finally
            {
                backend?.Dispose();
            }
        }
    }

    private async Task RelayAsync(
        string peer,
        SslStream client,
        SslStream backend,
        string clientAddress,
        string? clientName,
        bool maskClientInfo,
        AutoLogonCredential? autoLogon,
        uint backendSelected,
        uint clientRequested,
        uint backendRequested,
        CancellationToken ct)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var clientToBackend = PumpClientToBackendAsync(peer, client, backend, clientAddress, clientName, maskClientInfo, autoLogon, backendSelected, linked.Token);
        var backendToClient = PumpBackendToClientAsync(peer, backend, client, clientRequested, backendRequested, linked.Token);
        await Task.WhenAny(clientToBackend, backendToClient).ConfigureAwait(false);
        await linked.CancelAsync().ConfigureAwait(false);
        try
        {
            await Task.WhenAll(clientToBackend, backendToClient).ConfigureAwait(false);
        }
        catch (Exception e) when (IsExpectedConnectionError(e) || (e is OperationCanceledException))
        {
            // Ignore a disconnect on the peer side
        }
    }

    // backend -> client: rewrite clientRequestedProtocols in the first PDU (MCS Connect Response), then relay raw
    private async Task PumpBackendToClientAsync(string peer, SslStream backend, SslStream client, uint clientRequested, uint backendRequested, CancellationToken ct)
    {
        var hdr = new byte[4];
        if (!await StreamHelper.ReadFullAsync(backend, hdr, 0, 4, ct).ConfigureAwait(false))
        {
            return;
        }

        var len = (hdr[2] << 8) | hdr[3];
        if ((hdr[0] != 0x03) || (len < 4) || (len > MaxFrame))
        {
            await client.WriteAsync(hdr.AsMemory(0, 4), ct).ConfigureAwait(false);
        }
        else
        {
            var buf = ArrayPool<byte>.Shared.Rent(len);
            try
            {
                hdr.AsSpan(0, 4).CopyTo(buf);
                if (!await StreamHelper.ReadFullAsync(backend, buf, 4, len - 4, ct).ConfigureAwait(false))
                {
                    await client.WriteAsync(buf.AsMemory(0, 4), ct).ConfigureAwait(false);
                    return;
                }

                if ((backendRequested != clientRequested) &&
                    McsConnectResponse.PatchClientRequestedProtocols(buf.AsSpan(0, len), backendRequested, clientRequested))
                {
                    logger.DebugClientRequestedProtocolsRewritten(peer, backendRequested, clientRequested);
                }

                await client.WriteAsync(buf.AsMemory(0, len), ct).ConfigureAwait(false);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buf);
            }
        }

        await CopyAsync(backend, client, ct).ConfigureAwait(false);
    }

    // client -> backend: keep framing until the Client Info PDU is found, then fall back to raw relay after rewriting
    private async Task PumpClientToBackendAsync(string peer, SslStream client, SslStream backend, string clientAddress, string? clientName, bool maskClientInfo, AutoLogonCredential? autoLogon, uint backendProto, CancellationToken ct)
    {
        var hdr = new byte[4];
        var handled = false;
        var mcsPatched = false;
        while (!handled && !ct.IsCancellationRequested)
        {
            if (!await StreamHelper.ReadFullAsync(client, hdr, 0, 4, ct).ConfigureAwait(false))
            {
                return;
            }

            var len = (hdr[2] << 8) | hdr[3];
            if ((hdr[0] != 0x03) || (len < 4) || (len > MaxFrame))
            {
                await backend.WriteAsync(hdr.AsMemory(0, 4), ct).ConfigureAwait(false);
                break;
            }

            var buf = ArrayPool<byte>.Shared.Rent(len);
            try
            {
                hdr.AsSpan(0, 4).CopyTo(buf);
                if (!await StreamHelper.ReadFullAsync(client, buf, 4, len - 4, ct).ConfigureAwait(false))
                {
                    await backend.WriteAsync(buf.AsMemory(0, 4), ct).ConfigureAwait(false);
                    return;
                }

                byte[]? mod = null;
                try
                {
                    mod = ClientInfoRewriter.TryRewrite(buf.AsSpan(0, len), clientAddress, maskClientInfo, autoLogon, out var old);
                    if (mod is not null)
                    {
                        handled = true;
                        logger.DebugClientAddressRewritten(peer, old ?? "(empty)", clientAddress, maskClientInfo);
                        if (autoLogon is { } credential)
                        {
                            logger.DebugAutoLogonInjected(peer, credential.Domain, credential.User);
                        }
                    }
                }
                catch (InvalidDataException e)
                {
                    handled = true; // Info PDU but parsing failed -> forward as-is and relay raw from here on
                    logger.WarnClientInfoParseFailed(peer, e.Message);
                }

                if (mod is not null)
                {
                    await backend.WriteAsync(mod, ct).ConfigureAwait(false);
                }
                else
                {
                    if (!mcsPatched)
                    {
                        mcsPatched = TryPatchMcsConnectInitial(peer, buf.AsSpan(0, len), backendProto, clientName, maskClientInfo);
                    }

                    await backend.WriteAsync(buf.AsMemory(0, len), ct).ConfigureAwait(false);
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buf);
            }
        }

        await CopyAsync(client, backend, ct).ConfigureAwait(false);
    }

    private bool TryPatchMcsConnectInitial(string peer, Span<byte> pdu, uint backendProto, string? clientName, bool maskClientInfo)
    {
        var did = false;
        if ((backendProto != RdpConstants.ProtocolSsl) &&
            McsConnectInitial.PatchServerSelectedProtocol(pdu, RdpConstants.ProtocolSsl, backendProto))
        {
            did = true;
            logger.DebugServerSelectedProtocolRewritten(peer, backendProto);
        }

        if (((clientName is not null) || maskClientInfo) &&
            McsConnectInitial.PatchClientIdentity(pdu, clientName, maskClientInfo))
        {
            did = true;
            var detail = clientName is not null
                ? (maskClientInfo ? $"clientName=\"{clientName}\"+productId" : $"clientName=\"{clientName}\"")
                : "productId";
            logger.DebugClientIdentityRewritten(peer, detail);
        }

        return did;
    }

    private static async Task CopyAsync(Stream from, Stream to, CancellationToken ct)
    {
        var buf = ArrayPool<byte>.Shared.Rent(1 << 16); // 64KiB
        try
        {
            int n;
            while ((n = await from.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
            {
                await to.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (IsExpectedConnectionError(e) || (e is OperationCanceledException))
        {
            // Disconnect on the peer side
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }
}
