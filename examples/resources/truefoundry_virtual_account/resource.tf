# A keyless account for a workload that runs as an IAM role. The workload asks AWS for a web
# identity token and exchanges it for a token of this account.
resource "truefoundry_virtual_account" "orders" {
  name = "orders-prod"

  identity_provider_mappings = [{
    identity_provider = "aws-prod"
    claims = {
      sub = "arn:aws:iam::123456789012:role/orders-prod"
    }
  }]

  owner_team = "orders-team"
  tags = {
    environment = "prod"
  }
}
