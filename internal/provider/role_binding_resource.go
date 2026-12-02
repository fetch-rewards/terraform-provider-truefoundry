package provider

import (
	"context"
	"fmt"
	"regexp"

	"github.com/fetch-rewards/terraform-provider-truefoundry/internal/client"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var roleBindingName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,64}[a-z0-9]$`)

var (
	_ resource.Resource                   = (*roleBindingResource)(nil)
	_ resource.ResourceWithConfigure      = (*roleBindingResource)(nil)
	_ resource.ResourceWithImportState    = (*roleBindingResource)(nil)
	_ resource.ResourceWithValidateConfig = (*roleBindingResource)(nil)
)

type roleBindingResource struct {
	client *client.Client
}

func newRoleBindingResource() resource.Resource {
	return &roleBindingResource{}
}

type roleBindingModel struct {
	ID          types.String      `tfsdk:"id"`
	Name        types.String      `tfsdk:"name"`
	Subjects    []subjectModel    `tfsdk:"subjects"`
	Permissions []permissionModel `tfsdk:"permissions"`
}

type subjectModel struct {
	Type types.String `tfsdk:"type"`
	Name types.String `tfsdk:"name"`
}

type permissionModel struct {
	ResourceType types.String `tfsdk:"resource_type"`
	ResourceFqn  types.String `tfsdk:"resource_fqn"`
	Role         types.String `tfsdk:"role"`
}

func (r *roleBindingResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_role_binding"
}

func (r *roleBindingResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	nonEmpty := []validator.String{stringvalidator.LengthAtLeast(1)}
	resp.Schema = schema.Schema{
		MarkdownDescription: "A role binding grants roles on resources to users, teams, virtual accounts or agents. A binding " +
			"has either one subject with any number of permissions, or several subjects with one permission.\n\n" +
			"Creating a binding whose name is already taken fails, so the provider never takes over a binding it did " +
			"not create; import the binding to manage it.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Control plane ID of the role binding.",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Name of the role binding: 3 to 66 lowercase letters, digits and hyphens, starting with a " +
					"letter and ending with a letter or digit. Unique in the tenant. Changing it replaces the binding.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators: []validator.String{stringvalidator.RegexMatches(roleBindingName,
					"must be 3 to 66 lowercase letters, digits and hyphens, starting with a letter and ending with a letter or digit")},
			},
			"subjects": schema.SetNestedAttribute{
				MarkdownDescription: "Principals the permissions are granted to.",
				Required:            true,
				Validators:          []validator.Set{setvalidator.SizeAtLeast(1)},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"type": schema.StringAttribute{
							MarkdownDescription: "Kind of principal: `user`, `team`, `virtualaccount` or `agent`.",
							Required:            true,
							Validators:          []validator.String{stringvalidator.OneOf("user", "team", "virtualaccount", "agent")},
						},
						"name": schema.StringAttribute{
							MarkdownDescription: "Email address of a user, or the name of a team, virtual account or agent.",
							Required:            true,
							Validators:          nonEmpty,
						},
					},
				},
			},
			"permissions": schema.SetNestedAttribute{
				MarkdownDescription: "Roles granted on resources.",
				Required:            true,
				Validators:          []validator.Set{setvalidator.SizeAtLeast(1)},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"resource_type": schema.StringAttribute{
							MarkdownDescription: "Kind of resource the role applies to, such as `provider-account`.",
							Required:            true,
							Validators:          nonEmpty,
						},
						"resource_fqn": schema.StringAttribute{
							MarkdownDescription: "Fully qualified name of the resource.",
							Required:            true,
							Validators:          nonEmpty,
						},
						"role": schema.StringAttribute{
							MarkdownDescription: "Role granted on the resource, such as `provider-account-access`.",
							Required:            true,
							Validators:          nonEmpty,
						},
					},
				},
			},
		},
	}
}

func (r *roleBindingResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config roleBindingModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if len(config.Subjects) > 1 && len(config.Permissions) > 1 {
		resp.Diagnostics.AddAttributeError(path.Root("permissions"), "Too many subjects and permissions",
			"A role binding has either one subject with any number of permissions, or several subjects with one "+
				"permission. Split it into one binding per subject or per permission.")
	}
}

func (r *roleBindingResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (r *roleBindingResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan roleBindingModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || !requireClient(r.client, &resp.Diagnostics) {
		return
	}
	name := plan.Name.ValueString()
	existing, err := r.client.FindRoleBinding(ctx, name)
	if err != nil {
		resp.Diagnostics.AddError("Cannot read role binding "+name, err.Error())
		return
	}
	if existing != nil {
		resp.Diagnostics.AddAttributeError(path.Root("name"), "Role binding already exists",
			fmt.Sprintf("A role binding named %s already exists. Import it to manage it with Terraform: "+
				"terraform import <address> %s", name, name))
		return
	}
	if err := r.client.ApplyRoleBinding(ctx, plan.manifest()); err != nil {
		resp.Diagnostics.AddError("Cannot create role binding "+name, err.Error())
		return
	}
	created, err := r.client.FindRoleBinding(ctx, name)
	if err != nil || created == nil {
		resp.Diagnostics.AddError("Cannot read role binding "+name+" after creating it", errorOrMissing(err))
		return
	}
	plan.ID = types.StringValue(created.ID)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *roleBindingResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state roleBindingModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !requireClient(r.client, &resp.Diagnostics) {
		return
	}
	found, err := r.client.FindRoleBinding(ctx, state.Name.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Cannot read role binding "+state.Name.ValueString(), err.Error())
		return
	}
	if found == nil {
		resp.State.RemoveResource(ctx)
		return
	}
	state.fromBinding(*found)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *roleBindingResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state roleBindingModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !requireClient(r.client, &resp.Diagnostics) {
		return
	}
	if err := r.client.ApplyRoleBinding(ctx, plan.manifest()); err != nil {
		resp.Diagnostics.AddError("Cannot update role binding "+plan.Name.ValueString(), err.Error())
		return
	}
	plan.ID = state.ID
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *roleBindingResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state roleBindingModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !requireClient(r.client, &resp.Diagnostics) {
		return
	}
	if err := r.client.DeleteRoleBinding(ctx, state.ID.ValueString()); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Cannot delete role binding "+state.Name.ValueString(), err.Error())
	}
}

// ImportState takes the binding's name; Read fills in the rest.
func (r *roleBindingResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
}

func (m roleBindingModel) manifest() client.RoleBindingManifest {
	manifest := client.RoleBindingManifest{Name: m.Name.ValueString()}
	for _, s := range m.Subjects {
		manifest.Subjects = append(manifest.Subjects, client.RoleBindingSubject{Type: s.Type.ValueString(), Name: s.Name.ValueString()})
	}
	for _, p := range m.Permissions {
		manifest.Permissions = append(manifest.Permissions, client.RoleBindingPermission{
			ResourceType: p.ResourceType.ValueString(),
			ResourceFqn:  p.ResourceFqn.ValueString(),
			Role:         p.Role.ValueString(),
		})
	}
	return manifest
}

func (m *roleBindingModel) fromBinding(binding client.RoleBinding) {
	m.ID = types.StringValue(binding.ID)
	m.Name = types.StringValue(binding.Name)
	m.Subjects = nil
	for _, s := range binding.Manifest.Subjects {
		m.Subjects = append(m.Subjects, subjectModel{Type: types.StringValue(s.Type), Name: types.StringValue(s.Name)})
	}
	m.Permissions = nil
	for _, p := range binding.Manifest.Permissions {
		m.Permissions = append(m.Permissions, permissionModel{
			ResourceType: types.StringValue(p.ResourceType),
			ResourceFqn:  types.StringValue(p.ResourceFqn),
			Role:         types.StringValue(p.Role),
		})
	}
}
