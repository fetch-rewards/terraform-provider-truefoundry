package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/fetch-rewards/terraform-provider-truefoundry/internal/client"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// factories serve the provider against f. Each configured provider's settings go to settings,
// and its token source returns the fake's token without calling AWS.
func factories(f *fakeControlPlane, settings *client.AWSWebIdentity) map[string]func() (tfprotov6.ProviderServer, error) {
	tokens := func(_ context.Context, s client.AWSWebIdentity, _ *http.Client) (client.TokenSource, error) {
		if settings != nil {
			*settings = s
		}
		return func(context.Context) (string, error) { return fakeToken, nil }, nil
	}
	return map[string]func() (tfprotov6.ProviderServer, error){
		"truefoundry": providerserver.NewProtocol6WithError(newProvider("test", f.server.Client(), tokens)()),
	}
}

func providerConfig(host string) string {
	return fmt.Sprintf(`
provider "truefoundry" {
  host = %[1]q
  aws_web_identity = {
    audience            = "control-plane"
    virtual_account     = "terraform"
    role_arn            = "arn:aws:iam::123456789012:role/provisioner"
    profile             = "deploy"
    shared_config_files = ["./aws_config"]
  }
}
`, host)
}

func accountConfig(host, team, env, role string) string {
	return providerConfig(host) + fmt.Sprintf(`
resource "truefoundry_virtual_account" "app" {
  name = "app-dev"
  identity_provider_mappings = [{
    identity_provider = "aws"
    claims            = { sub = "arn:aws:iam::123456789012:role/app-dev" }
  }]
  owner_team = %q
  tags       = { env = %q }
}

resource "truefoundry_role_binding" "app" {
  name     = "app-dev-models"
  subjects = [{ type = "virtualaccount", name = truefoundry_virtual_account.app.name }]
  permissions = [{
    resource_type = "provider-integration"
    resource_fqn  = "tenant:provider:model"
    role          = %q
  }]
}
`, team, env, role)
}

func TestVirtualAccountAndRoleBinding(t *testing.T) {
	f := newFakeControlPlane(t)
	var settings client.AWSWebIdentity
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(f, &settings),
		CheckDestroy: func(*terraform.State) error {
			if !f.empty() {
				return fmt.Errorf("objects remain after destroy")
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: accountConfig(f.server.URL, "platform", "dev", "provider-integration-access"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrSet("truefoundry_virtual_account.app", "id"),
					resource.TestCheckResourceAttrSet("truefoundry_role_binding.app", "id"),
					func(*terraform.State) error {
						a, ok := f.account("app-dev")
						if !ok {
							return fmt.Errorf("account not created")
						}
						want := client.VirtualAccountManifest{
							Type: "virtual-account",
							Name: "app-dev",
							IdentityProviderMapping: []client.IdentityProviderMapping{{
								IdentityProvider: "aws",
								Claims:           map[string]string{"sub": "arn:aws:iam::123456789012:role/app-dev"},
							}},
							OwnedBy: &client.OwnedBy{Team: "platform"},
							Tags:    map[string]string{"env": "dev"},
						}
						if !reflect.DeepEqual(a.Manifest, want) {
							return fmt.Errorf("got manifest %+v, want %+v", a.Manifest, want)
						}
						b, ok := f.binding("app-dev-models")
						if !ok || len(b.Manifest.Subjects) != 1 || b.Manifest.Subjects[0] != (client.RoleBindingSubject{Type: "virtualaccount", Name: "app-dev"}) {
							return fmt.Errorf("unexpected binding %+v", b)
						}
						return nil
					},
					func(*terraform.State) error {
						want := client.AWSWebIdentity{
							Host:              f.server.URL,
							Audience:          "control-plane",
							VirtualAccount:    "terraform",
							RoleARN:           "arn:aws:iam::123456789012:role/provisioner",
							SessionName:       "terraform-provider-truefoundry",
							Profile:           "deploy",
							SharedConfigFiles: []string{"./aws_config"},
						}
						if !reflect.DeepEqual(settings, want) {
							return fmt.Errorf("got settings %+v, want %+v", settings, want)
						}
						return nil
					},
				),
			},
			{
				Config: accountConfig(f.server.URL, "data", "prod", "provider-integration-manager"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("truefoundry_virtual_account.app", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("truefoundry_role_binding.app", plancheck.ResourceActionUpdate),
				}},
				Check: func(*terraform.State) error {
					a, _ := f.account("app-dev")
					b, _ := f.binding("app-dev-models")
					if a.Manifest.OwnedBy.Team != "data" || a.Manifest.Tags["env"] != "prod" || b.Manifest.Permissions[0].Role != "provider-integration-manager" {
						return fmt.Errorf("update not applied: %+v %+v", a.Manifest, b.Manifest)
					}
					return nil
				},
			},
			{
				ResourceName:      "truefoundry_virtual_account.app",
				ImportState:       true,
				ImportStateId:     "app-dev",
				ImportStateVerify: true,
			},
			{
				ResourceName:      "truefoundry_role_binding.app",
				ImportState:       true,
				ImportStateId:     "app-dev-models",
				ImportStateVerify: true,
			},
			{
				PreConfig: func() { f.removeAccount("app-dev") },
				Config:    accountConfig(f.server.URL, "data", "prod", "provider-integration-manager"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("truefoundry_virtual_account.app", plancheck.ResourceActionCreate),
					plancheck.ExpectResourceAction("truefoundry_role_binding.app", plancheck.ResourceActionNoop),
				}},
			},
		},
	})
}

func TestNameChangeReplacesTheAccount(t *testing.T) {
	f := newFakeControlPlane(t)
	config := func(name string) string {
		return providerConfig(f.server.URL) + fmt.Sprintf(`
resource "truefoundry_virtual_account" "app" {
  name                       = %q
  identity_provider_mappings = [{ identity_provider = "aws", claims = { sub = "role" } }]
}
`, name)
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(f, nil),
		Steps: []resource.TestStep{
			{Config: config("app-one")},
			{
				Config: config("app-two"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("truefoundry_virtual_account.app", plancheck.ResourceActionDestroyBeforeCreate),
				}},
				Check: func(*terraform.State) error {
					if _, ok := f.account("app-one"); ok {
						return fmt.Errorf("the old account remains")
					}
					return nil
				},
			},
		},
	})
}

func TestCreateRefusesAnAccountItDidNotCreate(t *testing.T) {
	f := newFakeControlPlane(t)
	f.putAccount(client.VirtualAccountManifest{Type: "virtual-account", Name: "app-dev"})
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(f, nil),
		Steps: []resource.TestStep{{
			Config: providerConfig(f.server.URL) + `
resource "truefoundry_virtual_account" "app" {
  name                       = "app-dev"
  identity_provider_mappings = [{ identity_provider = "aws", claims = { sub = "role" } }]
}
`,
			ExpectError: regexp.MustCompile(`virtual account named app-dev already exists`),
		}},
	})
	if a, _ := f.account("app-dev"); a.Manifest.IdentityProviderMapping != nil {
		t.Errorf("the existing account was changed: %+v", a.Manifest)
	}
}

func TestRoleBindingRefusesManySubjectsWithManyPermissions(t *testing.T) {
	f := newFakeControlPlane(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(f, nil),
		Steps: []resource.TestStep{{
			Config: providerConfig(f.server.URL) + `
resource "truefoundry_role_binding" "app" {
  name     = "app-models"
  subjects = [{ type = "team", name = "a" }, { type = "team", name = "b" }]
  permissions = [
    { resource_type = "provider-integration", resource_fqn = "x", role = "r" },
    { resource_type = "provider-integration", resource_fqn = "y", role = "r" },
  ]
}
`,
			ExpectError: regexp.MustCompile(`Too many subjects and permissions`),
		}},
	})
}

func TestVirtualAccountNameIsValidated(t *testing.T) {
	f := newFakeControlPlane(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(f, nil),
		Steps: []resource.TestStep{{
			Config: providerConfig(f.server.URL) + `
resource "truefoundry_virtual_account" "app" {
  name                       = "App_Dev"
  identity_provider_mappings = [{ identity_provider = "aws", claims = { sub = "role" } }]
}
`,
			ExpectError: regexp.MustCompile(`must be 3 to 36 lowercase letters`),
		}},
	})
}

func TestProviderRequiresHTTPS(t *testing.T) {
	f := newFakeControlPlane(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(f, nil),
		Steps: []resource.TestStep{{
			Config: providerConfig("http://control-plane.example.com") + `
resource "truefoundry_virtual_account" "app" {
  name                       = "app-dev"
  identity_provider_mappings = [{ identity_provider = "aws", claims = { sub = "role" } }]
}
`,
			ExpectError: regexp.MustCompile(`must be an absolute https:// URL`),
		}},
	})
}

func TestHostIsNormalized(t *testing.T) {
	f := newFakeControlPlane(t)
	var settings client.AWSWebIdentity
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(f, &settings),
		Steps: []resource.TestStep{{
			Config: providerConfig(strings.Replace(f.server.URL, "https://", "HTTPS://", 1)+"/") + `
resource "truefoundry_virtual_account" "app" {
  name                       = "app-dev"
  identity_provider_mappings = [{ identity_provider = "aws", claims = { sub = "role" } }]
}
`,
			Check: func(*terraform.State) error {
				if settings.Host != f.server.URL {
					return fmt.Errorf("got host %q, want %q", settings.Host, f.server.URL)
				}
				return nil
			},
		}},
	})
}

func TestFailedLoginFailsThePlan(t *testing.T) {
	f := newFakeControlPlane(t)
	tokens := func(context.Context, client.AWSWebIdentity, *http.Client) (client.TokenSource, error) {
		return func(context.Context) (string, error) {
			return "", errors.New("look up the tenant at https://control-plane.example.com: returned HTTP 503")
		}, nil
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: map[string]func() (tfprotov6.ProviderServer, error){
			"truefoundry": providerserver.NewProtocol6WithError(newProvider("test", f.server.Client(), tokens)()),
		},
		Steps: []resource.TestStep{{
			// Only new resources: without logging in during configuration, this plan would make no
			// API call and pass.
			Config:      accountConfig(f.server.URL, "platform", "dev", "provider-integration-access"),
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(`Cannot authenticate to TrueFoundry(.|\n)*returned HTTP 503`),
		}},
	})
}
