# Lancert CLI

Lancert gets a trusted HTTPS certificate for an app on your private network,
with support for **private IPv4 and locally assigned IPv6 ULA addresses**.
You do not need to own a domain, set up DNS, or install a local certificate authority.

Lancert uses the standard ACME DNS-01 challenge. The CLI keeps the ACME
account, registration credentials, certificate, and private key on your
machine. The Lancert service assigns the public hostname and publishes the
short-lived DNS challenge records needed by the certificate authority.

## Install

The CLI supports macOS, Linux, and Windows on amd64 and arm64.

Download a prebuilt binary from the
[GitHub releases page](https://github.com/lucor/lancert-cli/releases).
Choose the archive for your operating system and architecture:

| Operating system | Architectures | Archive |
| --- | --- | --- |
| macOS (`darwin`) | `amd64`, `arm64` | `.tar.gz` |
| Linux | `amd64`, `arm64` | `.tar.gz` |
| Windows | `amd64`, `arm64` | `.zip` |

Extract the archive and add the directory containing `lancert` (or
`lancert.exe` on Windows) to your `PATH`.

On macOS or Linux, you can also install with Homebrew:

```console
brew install lucor/tap/lancert
```

Or install from source with Go:

```console
go install go.lucor.dev/lancert-cli/cmd/lancert@latest
```

## Get a certificate

Request a certificate for the address where your app is reachable:

```console
# IPv4
lancert 192.168.1.50

# IPv6 ULA
lancert fd12:3456:789a:1::25
```

On the first request, the CLI asks you to accept the selected certificate
authority's terms. It then prints output similar to:

```text
Certificate issued.
Hostname: quiet-otter.lancert.dev
Certificate: /home/alice/.config/lancert/certs/quiet-otter.lancert.dev/fullchain.pem
Private key: /home/alice/.config/lancert/certs/quiet-otter.lancert.dev/privkey.pem
```

The certificate covers both `quiet-otter.lancert.dev` and
`*.quiet-otter.lancert.dev`. Repeating the same command reuses every valid
certificate; renewal is handled by `lancert renew`.

By default, the CLI uses Let's Encrypt. Its terms, policies, and rate limits
apply. Use `--acme-directory` to select another ACME-compatible certificate
authority.

If you are unsure which address to use, run `lancert` without an argument. It
lists supported addresses on active local network interfaces and shows the
command to run. Lancert does not select an address or request a certificate
until you provide one explicitly.

## Supported addresses

| Target | Accepted ranges | DNS records |
| --- | --- | --- |
| Private IPv4 | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918) | `A` |
| Locally assigned IPv6 ULA | `fd00::/8` | `AAAA` |

The Lancert service publishes address records for the assigned hostname and
its wildcard using the registered address family. Other address ranges are
rejected, including public, loopback, link-local, and CGNAT addresses.

## Renew certificates

```console
lancert renew
```

When the certificate authority provides ACME Renewal Information (ARI), the
command chooses a stable time inside its suggested renewal window. If ARI is
unavailable, it renews certificates within 30 days of expiry. Schedule it with
cron or systemd on Linux, launchd on macOS, or Task Scheduler on Windows.

## List managed certificates

```console
lancert list
```

Prints a table of every locally registered target with its hostname, private
IP address, certificate expiration, and certificate path:

```text
HOSTNAME                 IP            EXPIRES     CERTIFICATE
blue-fox.lancert.dev     10.0.0.12     in 18 days  /home/alice/.config/lancert/certs/blue-fox.lancert.dev/fullchain.pem
quiet-otter.lancert.dev  192.168.1.50  in 61 days  /home/alice/.config/lancert/certs/quiet-otter.lancert.dev/fullchain.pem
```

Registrations are sorted by hostname. The command handles missing, expired,
and unreadable certificates gracefully, using `not found` or `unreadable`
in place of the certificate path when appropriate.

## Disable a registration

```console
lancert disable 192.168.1.50
lancert disable fd12:3456:789a:1::25
lancert disable --yes 192.168.1.50
```

Provide the private IP of an existing local registration. Lancert shows the
registered hostname and asks for confirmation. Use `--yes` to skip this prompt
in scripts.

Disabling permanently withdraws the hostname's DNS records and prevents future
DNS-01 updates for it. Once the service confirms, Lancert removes the
registration from local management, so `list` and `renew` skip it. The CLI
keeps your certificate and private key files, including backups.

Disabling does not revoke issued certificates. Before disabling, keep any
certificate authority information you would need to revoke them outside Lancert.
To register the same IP again, run `lancert <private-ip>`. The new registration
gets a new hostname.

Avoid running state-changing Lancert commands at the same time with the same
configuration directory.

## Where Lancert stores data

Lancert stores its data in your standard configuration directory:

- Linux: `${XDG_CONFIG_HOME:-~/.config}/lancert`
- macOS: `~/Library/Application Support/lancert`
- Windows: `%AppData%\lancert`

For example, on Linux:

```text
~/.config/lancert/
├── accounts/
│   ├── <acme-directory-hash>.pem
│   └── <acme-directory-hash>.terms
├── registrations/
│   ├── 192_168_1_50.json
│   └── fd12_3456_789a_1__25.json
└── certs/
    └── quiet-otter.lancert.dev/
        ├── fullchain.pem
        ├── fullchain.pem.bak
        ├── privkey.pem
        └── privkey.pem.bak
```

`accounts` stores one ACME account key and terms record for each certificate
authority. `registrations` stores the Lancert credentials and renewal settings
for each target IP. The `.bak` files hold the certificate and key replaced by
the latest renewal.

## Advanced options

```console
lancert --email alice@example.com 192.168.1.50
lancert --accept-terms 192.168.1.50
lancert --acme-directory https://acme-staging-v02.api.letsencrypt.org/directory 192.168.1.50
lancert --api-url https://lancert.dev 192.168.1.50
lancert --config-dir /absolute/path 192.168.1.50
```

Use `--accept-terms` for an explicitly configured non-interactive first run. A
registration remembers its Lancert API, ACME directory, and contact email so
renewal keeps using the same authority.

`--ca-cert` and `--dns-server` are available for local ACME interoperability
testing with an authority such as Pebble.

## Development

To work on the CLI, use [mise](https://mise.jdx.dev/):

```console
mise run check
mise run race
mise run build
mise run release-snapshot
```

## License

MIT. See [LICENSE](LICENSE).
