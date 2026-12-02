# The provider authenticates as the virtual account "terraform" without a stored secret. It finds
# the token exchange endpoint from host, assumes role_arn, asks AWS for a web identity token with the
# given audience, and exchanges that token. The account's identity provider mapping must accept the
# role.
provider "truefoundry" {
  host = "https://truefoundry.example.com"

  aws_web_identity = {
    audience        = "truefoundry"
    virtual_account = "terraform"
    role_arn        = "arn:aws:iam::123456789012:role/truefoundry-provisioner"
  }
}
