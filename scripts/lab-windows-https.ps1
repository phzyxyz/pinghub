# Verify the demo certificate with a connection-scoped root and online
# revocation checks. Do not change the user's Windows certificate stores.
param(
    [Parameter(Mandatory)][string] $CaFile,
    [Parameter(Mandatory)][int] $Port
)
$ErrorActionPreference = 'Stop'
$root = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem(
    [System.IO.File]::ReadAllText($CaFile)
)
try {
    foreach ($protocol in 'Tls12', 'Tls13') {
        $handler = [System.Net.Http.SocketsHttpHandler]::new()
        $handler.UseProxy = $false
        $handler.SslOptions.EnabledSslProtocols = $protocol
        $handler.SslOptions.CertificateRevocationCheckMode = 'Online'
        $policy = [System.Security.Cryptography.X509Certificates.X509ChainPolicy]::new()
        $policy.TrustMode = 'CustomRootTrust'
        $null = $policy.CustomTrustStore.Add($root)
        $policy.RevocationMode = 'Online'
        $policy.RevocationFlag = 'ExcludeRoot'
        $handler.SslOptions.CertificateChainPolicy = $policy
        $client = [System.Net.Http.HttpClient]::new($handler)
        try {
            $client.Timeout = [TimeSpan]::FromSeconds(12)
            $response = $client.GetAsync("https://localhost:$Port/").GetAwaiter().GetResult()
            try {
                if ([int]$response.StatusCode -ne 200) { throw "Unexpected status for $protocol" }
                Write-Output "PASS .NET $protocol with scoped CA and online revocation checks"
            } finally {
                $response.Dispose()
            }
        } finally {
            $client.Dispose()
        }
    }
} finally {
    $root.Dispose()
}
