$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$config = [Console]::In.ReadToEnd() | ConvertFrom-Json

if ($config.action -eq 'snapshot') {
    $result = @{ ipv4 = 0; ipv6 = 0 }
    foreach ($family in @('IPv4', 'IPv6')) {
        $prefix = if ($family -eq 'IPv4') { '0.0.0.0/0' } else { '::/0' }
        $routes = @(Get-NetRoute -AddressFamily $family -DestinationPrefix $prefix -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
            Where-Object { $_.InterfaceIndex -ne $config.exclude } |
            Sort-Object @{ Expression = { $_.RouteMetric + $_.InterfaceMetric } })
        foreach ($route in $routes) {
            $interface = Get-NetIPInterface -InterfaceIndex $route.InterfaceIndex -AddressFamily $family -ErrorAction SilentlyContinue
            if ($interface.ConnectionState -eq 'Connected') {
                $result[$family.ToLower()] = [uint32]$route.InterfaceIndex
                break
            }
        }
    }
    $result | ConvertTo-Json -Compress
    exit 0
}

$index = [uint32]$config.index
foreach ($family in @('IPv4', 'IPv6')) {
    if ($family -eq 'IPv6' -and !$config.ipv6) { continue }
    Set-NetIPInterface -InterfaceIndex $index -AddressFamily $family -Dhcp Disabled -AutomaticMetric Disabled `
        -InterfaceMetric 1 -NlMtuBytes $config.mtu -RouterDiscovery Disabled -DadTransmits 0 -ErrorAction Stop
}
foreach ($address in $config.addresses) {
    $parts = $address.Split('/')
    New-NetIPAddress -InterfaceIndex $index -IPAddress $parts[0] -PrefixLength ([byte]$parts[1]) `
        -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
}
Set-DnsClientServerAddress -InterfaceIndex $index -ServerAddresses '198.18.0.2' -ErrorAction Stop
Set-DnsClient -InterfaceIndex $index -RegisterThisConnectionsAddress $false -ErrorAction Stop
foreach ($prefix in $config.routes) {
    $nextHop = if ($prefix.Contains(':')) { '::' } else { '0.0.0.0' }
    New-NetRoute -InterfaceIndex $index -DestinationPrefix $prefix -NextHop $nextHop -RouteMetric 0 `
        -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
}
