package provider

import (
	"context"
	"fmt"
	"regexp"

	"github.com/fetch-rewards/terraform-provider-truefoundry/internal/client"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var virtualAccountName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,34}[a-z0-9]$`)

var (
	_ resource.Resource                = (*virtualAccountResource)(nil)
	_ resource.ResourceWithConfigure   = (*virtualAccountResource)(nil)
	_ resource.ResourceWithImportState = (*virtualAccountResource)(nil)
)

type virtualAccountResource struct {
	client *client.Client
}

func newVirtualAccountResource() resource.Resource {
	return &virtualAccountResource{}
}

type virtualAccountModel struct {
	ID                       types.String   `tfsdk:"id"`
	Name                     types.String   `tfsdk:"name"`
	IdentityProviderMappings []mappingModel `tfsdk:"identity_provider_mappings"`
	OwnerTeam                types.String   `tfsdk:"owner_team"`
	Tags                     types.Map      `tfsdk:"tags"`
}

type mappingModel struct {
	IdentityProvider types.String `tfsdk:"identity_provider"`
	Claims           types.Map    `tfsdk:"claims"`
}

func (r *virtualAccountResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_virtual_account"
}

func (r *virtualAccountResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A virtual account that workloads act as by exchanging a token from an identity provider, such as " +
			"an AWS web identity token for an IAM role. The account has no static API token. Grant it access with " +
			"`truefoundry_role_binding`.\n\n" +
			"Creating an account whose name is already taken fails, so the provider never takes over an account " +
			"it did not create; import the account to manage it.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Control plane ID of the virtual account.",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Name of the virtual account: 3 to 36 lowercase letters, digits and hyphens, starting with a " +
					"letter and ending with a letter or digit. Changing it replaces the account.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators: []validator.String{stringvalidator.RegexMatches(virtualAccountName,
					"must be 3 to 36 lowercase letters, digits and hyphens, starting with a letter and ending with a letter or digit")},
			},
			"identity_provider_mappings": schema.SetNestedAttribute{
				MarkdownDescription: "Identity providers whose tokens may act as the account. A token is accepted when it comes " +
					"from `identity_provider` and carries every claim in `claims`.",
				Required:   true,
				Validators: []validator.Set{setvalidator.SizeAtLeast(1)},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"identity_provider": schema.StringAttribute{
							MarkdownDescription: "Name of the identity provider integration.",
							Required:            true,
							Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
						},
						"claims": schema.MapAttribute{
							MarkdownDescription: "Claims the token must carry, such as `{ sub = \"arn:aws:iam::123456789012:role/app\" }`.",
							ElementType:         types.StringType,
							Required:            true,
							Validators:          []validator.Map{mapvalidator.SizeAtLeast(1)},
						},
					},
				},
			},
			"owner_team": schema.StringAttribute{
				MarkdownDescription: "Team that owns the account. Unset leaves the account without an owning team.",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"tags": schema.MapAttribute{
				MarkdownDescription: "Key-value tags of the account.",
				ElementType:         types.StringType,
				Optional:            true,
			},
		},
	}
}

func (r *virtualAccountResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (r *virtualAccountResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan virtualAccountModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || !requireClient(r.client, &resp.Diagnostics) {
		return
	}
	name := plan.Name.ValueString()
	existing, err := r.client.FindVirtualAccount(ctx, name)
	if err != nil {
		resp.Diagnostics.AddError("Cannot read virtual account "+name, err.Error())
		return
	}
	if existing != nil {
		resp.Diagnostics.AddAttributeError(path.Root("name"), "Virtual account already exists",
			fmt.Sprintf("A virtual account named %s already exists. Import it to manage it with Terraform: "+
				"terraform import <address> %s", name, name))
		return
	}
	manifest, diags := plan.manifest(ctx)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.ApplyVirtualAccount(ctx, manifest); err != nil {
		resp.Diagnostics.AddError("Cannot create virtual account "+name, err.Error())
		return
	}
	created, err := r.client.FindVirtualAccount(ctx, name)
	if err != nil || created == nil {
		resp.Diagnostics.AddError("Cannot read virtual account "+name+" after creating it", errorOrMissing(err))
		return
	}
	plan.ID = types.StringValue(created.ID)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *virtualAccountResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state virtualAccountModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !requireClient(r.client, &resp.Diagnostics) {
		return
	}
	found, err := r.client.FindVirtualAccount(ctx, state.Name.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Cannot read virtual account "+state.Name.ValueString(), err.Error())
		return
	}
	if found == nil {
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(state.fromAccount(ctx, *found)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *virtualAccountResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state virtualAccountModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !requireClient(r.client, &resp.Diagnostics) {
		return
	}
	manifest, diags := plan.manifest(ctx)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.ApplyVirtualAccount(ctx, manifest); err != nil {
		resp.Diagnostics.AddError("Cannot update virtual account "+plan.Name.ValueString(), err.Error())
		return
	}
	plan.ID = state.ID
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *virtualAccountResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state virtualAccountModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !requireClient(r.client, &resp.Diagnostics) {
		return
	}
	if err := r.client.DeleteVirtualAccount(ctx, state.ID.ValueString()); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Cannot delete virtual account "+state.Name.ValueString(), err.Error())
	}
}

// ImportState takes the account's name; Read fills in the rest.
func (r *virtualAccountResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
}

func (m virtualAccountModel) manifest(ctx context.Context) (client.VirtualAccountManifest, diag.Diagnostics) {
	var diags diag.Diagnostics
	manifest := client.VirtualAccountManifest{Name: m.Name.ValueString()}
	for _, mapping := range m.IdentityProviderMappings {
		claims := map[string]string{}
		diags.Append(mapping.Claims.ElementsAs(ctx, &claims, false)...)
		manifest.IdentityProviderMapping = append(manifest.IdentityProviderMapping, client.IdentityProviderMapping{
			IdentityProvider: mapping.IdentityProvider.ValueString(),
			Claims:           claims,
		})
	}
	if !m.OwnerTeam.IsNull() {
		manifest.OwnedBy = &client.OwnedBy{Team: m.OwnerTeam.ValueString()}
	}
	if !m.Tags.IsNull() {
		diags.Append(m.Tags.ElementsAs(ctx, &manifest.Tags, false)...)
	}
	return manifest, diags
}

// fromAccount replaces the model's values with the account's. Empty tags stay null when the
// configuration has none, so an account without tags shows no difference.
func (m *virtualAccountModel) fromAccount(ctx context.Context, account client.VirtualAccount) diag.Diagnostics {
	var diags diag.Diagnostics
	m.ID = types.StringValue(account.ID)
	m.Name = types.StringValue(account.Manifest.Name)
	m.IdentityProviderMappings = nil
	for _, mapping := range account.Manifest.IdentityProviderMapping {
		claims, d := types.MapValueFrom(ctx, types.StringType, mapping.Claims)
		diags.Append(d...)
		m.IdentityProviderMappings = append(m.IdentityProviderMappings, mappingModel{
			IdentityProvider: types.StringValue(mapping.IdentityProvider),
			Claims:           claims,
		})
	}
	if account.Manifest.OwnedBy != nil && account.Manifest.OwnedBy.Team != "" {
		m.OwnerTeam = types.StringValue(account.Manifest.OwnedBy.Team)
	} else {
		m.OwnerTeam = types.StringNull()
	}
	m.Tags = stringMap(account.Manifest.Tags, m.Tags, &diags)
	return diags
}

// stringMap converts values to a map attribute, keeping a null prior value when values is empty.
func stringMap(values map[string]string, prior types.Map, diags *diag.Diagnostics) types.Map {
	if len(values) == 0 && prior.IsNull() {
		return types.MapNull(types.StringType)
	}
	elements := make(map[string]attr.Value, len(values))
	for k, v := range values {
		elements[k] = types.StringValue(v)
	}
	out, d := types.MapValue(types.StringType, elements)
	diags.Append(d...)
	return out
}
