// Package provider implements the TrueFoundry Terraform provider.
package provider

import (
	"context"
	"net/http"
	"time"

	"github.com/fetch-rewards/terraform-provider-truefoundry/internal/client"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const httpTimeout = 60 * time.Second

// tokenSourceFactory builds the token source for a configured provider. Tests replace it so they
// need no AWS credentials.
type tokenSourceFactory func(ctx context.Context, settings client.AWSWebIdentity, httpClient *http.Client) (client.TokenSource, error)

var _ provider.Provider = (*truefoundryProvider)(nil)

type truefoundryProvider struct {
	version    string
	httpClient *http.Client
	tokens     tokenSourceFactory
}

// New returns a constructor for the provider at version.
func New(version string) func() provider.Provider {
	return newProvider(version, &http.Client{Timeout: httpTimeout}, client.NewAWSWebIdentityTokenSource)
}

func newProvider(version string, httpClient *http.Client, tokens tokenSourceFactory) func() provider.Provider {
	return func() provider.Provider {
		return &truefoundryProvider{version: version, httpClient: httpClient, tokens: tokens}
	}
}

type providerModel struct {
	Host           types.String         `tfsdk:"host"`
	AWSWebIdentity *awsWebIdentityModel `tfsdk:"aws_web_identity"`
}

type awsWebIdentityModel struct {
	Audience          types.String `tfsdk:"audience"`
	VirtualAccount    types.String `tfsdk:"virtual_account"`
	RoleARN           types.String `tfsdk:"role_arn"`
	SessionName       types.String `tfsdk:"session_name"`
	Profile           types.String `tfsdk:"profile"`
	SharedConfigFiles types.List   `tfsdk:"shared_config_files"`
	Region            types.String `tfsdk:"region"`
	DurationSeconds   types.Int64  `tfsdk:"duration_seconds"`
}

func (p *truefoundryProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "truefoundry"
	resp.Version = p.version
}

func (p *truefoundryProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages TrueFoundry virtual accounts and role bindings. The provider authenticates " +
			"without a stored secret: AWS signs a web identity token for an IAM role, and the control plane " +
			"exchanges it for a short-lived token of a virtual account whose identity provider mapping accepts that role.",
		Attributes: map[string]schema.Attribute{
			"host": schema.StringAttribute{
				MarkdownDescription: "Base URL of the TrueFoundry control plane, such as `https://truefoundry.example.com`. Must use HTTPS. " +
					"The provider asks the control plane which tenant it serves, reads the token exchange endpoint from that " +
					"tenant's OpenID Connect discovery document, and sends tokens only to an HTTPS endpoint on this host.",
				Required: true,
			},
			"aws_web_identity": schema.SingleNestedAttribute{
				MarkdownDescription: "Authenticate with an AWS web identity token. The base AWS credentials come from the " +
					"standard AWS chain, narrowed by `profile` and `shared_config_files`.",
				Required: true,
				Attributes: map[string]schema.Attribute{
					"audience": schema.StringAttribute{
						MarkdownDescription: "Audience of the AWS web identity token. The control plane's identity provider must accept it.",
						Required:            true,
					},
					"virtual_account": schema.StringAttribute{
						MarkdownDescription: "Virtual account the provider acts as. Its identity provider mapping must accept the IAM role, " +
							"and it needs permission to manage the virtual accounts and role bindings in the configuration.",
						Required: true,
					},
					"role_arn": schema.StringAttribute{
						MarkdownDescription: "IAM role to assume before requesting the web identity token. Unset uses the base credentials' own role.",
						Optional:            true,
					},
					"session_name": schema.StringAttribute{
						MarkdownDescription: "Session name for `role_arn`.",
						Optional:            true,
					},
					"profile": schema.StringAttribute{
						MarkdownDescription: "AWS shared configuration profile for the base credentials.",
						Optional:            true,
					},
					"shared_config_files": schema.ListAttribute{
						MarkdownDescription: "AWS shared configuration files to read `profile` from.",
						ElementType:         types.StringType,
						Optional:            true,
					},
					"region": schema.StringAttribute{
						MarkdownDescription: "Region of the STS endpoint. Defaults to the AWS configuration's region, or `" + client.DefaultRegion + "`.",
						Optional:            true,
					},
					"duration_seconds": schema.Int64Attribute{
						MarkdownDescription: "Lifetime asked of AWS for the web identity token, from 60 to 3600 seconds. Defaults to 300.",
						Optional:            true,
						Validators:          []validator.Int64{int64validator.Between(60, 3600)},
					},
				},
			},
		},
	}
}

func (p *truefoundryProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var config providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Values computed from other resources are unknown during validation; resources then report
	// that the provider is not configured.
	if config.Host.IsUnknown() || config.AWSWebIdentity == nil || anyUnknown(config.AWSWebIdentity) {
		return
	}
	identity := config.AWSWebIdentity
	host, err := client.NormalizeHost(config.Host.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("host"), "Invalid URL", "The host "+err.Error()+".")
		return
	}
	settings := client.AWSWebIdentity{
		Host:            host,
		Audience:        identity.Audience.ValueString(),
		VirtualAccount:  identity.VirtualAccount.ValueString(),
		RoleARN:         identity.RoleARN.ValueString(),
		SessionName:     identity.SessionName.ValueString(),
		Profile:         identity.Profile.ValueString(),
		Region:          identity.Region.ValueString(),
		DurationSeconds: int32(identity.DurationSeconds.ValueInt64()),
	}
	if settings.SessionName == "" {
		settings.SessionName = "terraform-provider-truefoundry"
	}
	resp.Diagnostics.Append(identity.SharedConfigFiles.ElementsAs(ctx, &settings.SharedConfigFiles, false)...)
	if resp.Diagnostics.HasError() {
		return
	}
	tokens, err := p.tokens(ctx, settings, p.httpClient)
	if err != nil {
		resp.Diagnostics.AddError("Cannot configure AWS web identity authentication", err.Error())
		return
	}
	// Log in now, so a wrong host, an unreachable control plane or a refused role fails the plan,
	// even one that only creates resources and would otherwise call the API first during apply.
	// The token is reused by the resources.
	if _, err := tokens(ctx); err != nil {
		resp.Diagnostics.AddError("Cannot authenticate to TrueFoundry", err.Error())
		return
	}
	c := client.New(host, p.httpClient, tokens, "terraform-provider-truefoundry/"+p.version)
	resp.ResourceData = c
	resp.DataSourceData = c
}

func anyUnknown(m *awsWebIdentityModel) bool {
	for _, v := range []interface{ IsUnknown() bool }{m.Audience, m.VirtualAccount, m.RoleARN, m.SessionName, m.Profile, m.SharedConfigFiles, m.Region, m.DurationSeconds} {
		if v.IsUnknown() {
			return true
		}
	}
	return false
}

func (p *truefoundryProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		newVirtualAccountResource,
		newRoleBindingResource,
	}
}

func (p *truefoundryProvider) DataSources(context.Context) []func() datasource.DataSource {
	return nil
}
