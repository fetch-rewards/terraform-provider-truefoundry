# One subject with several permissions: the account may use two models.
resource "truefoundry_role_binding" "orders_models" {
  name = "orders-prod-models"

  subjects = [{
    type = "virtualaccount"
    name = truefoundry_virtual_account.orders.name
  }]

  permissions = [
    {
      resource_type = "provider-integration"
      resource_fqn  = "my-tenant:virtual-model:chat:model:large"
      role          = "provider-integration-access"
    },
    {
      resource_type = "provider-integration"
      resource_fqn  = "my-tenant:virtual-model:chat:model:small"
      role          = "provider-integration-access"
    },
  ]
}
