# certwatch

A certificate does not fail loudly. It expires on a Sunday, the browser warning goes to whoever visits first, and the first you hear about it is a user. The same is true of the quieter failures: a chain that lost an intermediate, a certificate issued for the wrong name, a host still speaking TLS 1.0 because someone disabled the wrong setting years ago.

certwatch checks the certificates of a list of hosts and exits non-zero when one is broken or about to expire, so it can run from cron or a CI job and be the thing that tells you.

```
$ certwatch example.com expired.badssl.com self-signed.badssl.com
expired.badssl.com      ERROR  x509: certificate has expired or is not yet valid ... [expired 4263 days ago, issuer CN=COMODO RSA Domain Validation Secure Server CA,...]
self-signed.badssl.com  ERROR  x509: certificate signed by unknown authority [expires in 723 days, issuer CN=*.badssl.com,O=BadSSL,...]
example.com             OK     expires in 70 days, TLS 1.3, CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US
$ echo $?
1
```

The detail in the brackets is the part that matters in practice. "Certificate signed by unknown authority" alone does not tell you whether the certificate is expired, self-signed or missing an intermediate; the expiry and the issuer do.

## Building it

```
go build -o certwatch .
```

Standard library only. No dependencies, nothing to keep updated.

## Using it

```
certwatch [flags] [host...]
certwatch -l hosts.txt
cat hosts.txt | certwatch
certwatch -json -l hosts.txt | jq '[.[] | select(.error != "")]'
```

| Flag | Default | Meaning |
|---|---|---|
| `-l` | none | file of hosts, one per line; `#` comments and blank lines are skipped |
| `-port` | 443 | port to use when the host does not carry one |
| `-timeout` | 10s | dial and handshake timeout per host |
| `-warn` | 30 | warn when a certificate expires within this many days |
| `-json` | off | print the report as JSON |
| `-c` | 8 | hosts checked at once |
| `-servername` | none | override the SNI name, for a host behind a shared address |
| `-q` | off | print only the hosts with a problem |
| `-revocation` | off | fetch the CRL and check whether the certificate is on it |
| `-version` | off | print the version and exit |

A host may be written `example.com`, `example.com:8443`, or `https://example.com/`. IPv6 literals work in their bracketed form, `[2001:db8::1]:443`.

Exit codes: `0` when every host is fine and outside the warning window, `1` when any host has an error or expires within `-warn` days, `2` when the command line itself is wrong. That distinction is what lets cron alert on `1` without alerting on a typo.

## What it checks

The certificate chain is verified the way a browser verifies it, against the system roots, with the hostname checked against the certificate's names. On top of that the report carries the expiry date and days remaining, the issuer, the negotiated TLS version and cipher, the chain length, and whether the certificate is self-signed.

Verification happens after the certificate has been read, not before. That is deliberate: if verification ran first, an expired certificate would abort the handshake and the tool would have nothing to report except "handshake failed". Collecting first and judging second is what makes the error message useful.

## Running it from cron

```
17 6 * * * /usr/local/bin/certwatch -l /etc/certwatch/hosts.txt -warn 21 -q || mail -s "certificates" you@example.com
```

`-q` keeps the mail empty when everything is fine, and the exit code keeps it silent unless something is wrong.

## Limits

It checks what the server presents over TCP to the port you name. A revoked certificate that has not expired reads as OK unless you pass `-revocation`, and even then only the CRL path is checked, not OCSP.

`-revocation` is off by default on purpose. The CRL URL comes from the certificate, so fetching it tells whoever controls that URL that you are looking at this certificate, from your address. That is a real trade and it should be the user's decision, not the tool's. When it is on, the CRL is fetched with a timeout, its signature is checked against the certificate's issuer, and the report says one of: revoked with a date, not revoked, no CRL distribution point, or could not check with the reason. It does not test other protocol versions or cipher suites beyond what the handshake negotiates, which is why it can say "TLS 1.0" but cannot tell you whether the host would also accept something worse. It is not a replacement for a scanner that enumerates every protocol and cipher, and it is not a monitor: there is no state between runs, so it cannot tell you a certificate changed since yesterday.

One host per line, no per-host overrides. If you need a different port or SNI for one host, run it twice with different flags.

## Tests

```
go test ./...
```

The revocation tests build a throwaway CA, a leaf and a CRL in memory, serve the CRL from a local server, and check the four outcomes: revoked, clean, a CRL signed by the wrong CA, and a server that answers with junk or a 404.

The other tests use `httptest`'s TLS server, so they run with no network: reading a certificate and its negotiated parameters, reporting a self-signed certificate as a verification error while still returning its details, a refused connection, and the version naming. The command was also exercised by hand against live hosts, including `expired.badssl.com`, `wrong.host.badssl.com` and `self-signed.badssl.com`, which is where the error output above comes from.

## Licence

No licence yet. Open an issue if you want to use it and I will add one.
