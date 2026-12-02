package main

import (
	"context"
	"flag"
	"log"

	"github.com/fetch-rewards/terraform-provider-truefoundry/internal/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
)

// Generate the documentation in docs/ from the schema and examples/.
//go:generate go tool tfplugindocs generate --provider-name truefoundry

// version is set by the release build.
var version = "dev"

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "run the provider with support for debuggers")
	flag.Parse()

	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.terraform.io/fetch-rewards/truefoundry",
		Debug:   debug,
	})
	if err != nil {
		log.Fatal(err)
	}
}
