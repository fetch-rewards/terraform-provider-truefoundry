# Terraform Provider for TrueFoundry

Manages [TrueFoundry](https://www.truefoundry.com/) virtual accounts and role bindings.

- `truefoundry_virtual_account`: an account that workloads act as by exchanging a token from an
  identity provider, such as an AWS web identity token for an IAM role. It has no static API token.
- `truefoundry_role_binding`: grants roles on resources to users, teams, virtual accounts or agents.

The provider itself authenticates without a stored secret. It asks AWS STS for a web identity token
for an IAM role and exchanges that token at the control plane for a short-lived token of a virtual
account whose identity provider mapping accepts the role. No API key is read, written or kept in
state. The provider finds the token exchange endpoint from `host`: it asks the control plane which
tenant it serves, then reads that tenant's OpenID Connect discovery document.

```terraform
provider "truefoundry" {
  host = "https://truefoundry.example.com"

  aws_web_identity = {
    audience        = "truefoundry"
    virtual_account = "terraform"
    role_arn        = "arn:aws:iam::123456789012:role/truefoundry-provisioner"
  }
}
```

See [docs/](docs/) for every argument and [examples/](examples/) for configurations.

## Requirements

- Terraform 1.10 or later
- Go, at the version in `go.mod`, to build the provider

The IAM role the provider uses needs `sts:GetWebIdentityToken` for the configured audience. Its
virtual account needs permission to manage the virtual accounts and role bindings in the
configuration.

## Safety

- Creating a virtual account or role binding whose name is already taken fails. The control plane's
  apply would otherwise take the object over, so the provider never changes an object it did not
  create. Import an existing object by name to manage it.
- A role binding has either one subject with any number of permissions, or several subjects with one
  permission. Other shapes fail validation.
- The token exchange endpoint must use HTTPS on `host`, and the discovery document must name the
  tenant's issuer on `host`. Differences in how the host is written, such as letter case or the
  default port, are tolerated; a different host is refused. No request follows redirects, and no
  error message includes a token.

## Development

```shell
go build ./...
go test -race ./...   # runs Terraform against an in-memory control plane; needs terraform on PATH
go generate ./...     # regenerates docs/ from the schema and examples/
```

## Releasing

Pushing a tag such as `v0.1.0` runs [GoReleaser](https://goreleaser.com/), which builds the
platform archives, signs the checksum file and publishes a GitHub release that the Terraform
Registry picks up. The workflow needs the `GPG_PRIVATE_KEY` and `PASSPHRASE` repository secrets,
and the key's public half must be added to the registry namespace.

## License

[Mozilla Public License 2.0](LICENSE)
