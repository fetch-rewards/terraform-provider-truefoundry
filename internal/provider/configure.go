package provider

import (
	"fmt"

	"github.com/fetch-rewards/terraform-provider-truefoundry/internal/client"
	"github.com/hashicorp/terraform-plugin-framework/diag"
)

// configuredClient returns the client the provider configured, or nil before configuration.
func configuredClient(providerData any, diags *diag.Diagnostics) *client.Client {
	if providerData == nil {
		return nil
	}
	c, ok := providerData.(*client.Client)
	if !ok {
		diags.AddError("Unexpected provider data", fmt.Sprintf("Expected *client.Client, got %T.", providerData))
		return nil
	}
	return c
}

// requireClient reports whether c is usable, adding an error when it is not.
func requireClient(c *client.Client, diags *diag.Diagnostics) bool {
	if c == nil {
		diags.AddError("Provider not configured",
			"The TrueFoundry provider has no usable configuration. Check that host and aws_web_identity are set "+
				"and known before resources are applied.")
		return false
	}
	return true
}

func errorOrMissing(err error) string {
	if err != nil {
		return err.Error()
	}
	return "The control plane accepted the change, but the object was not found afterwards."
}
