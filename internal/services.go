package internal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"cloud.google.com/go/run/apiv2/runpb"
	"github.com/hashicorp/go-hclog"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Public principals in GCP IAM. A binding to either lets callers outside the
// organization reach the service.
const (
	memberAllUsers              = "allUsers"
	memberAllAuthenticatedUsers = "allAuthenticatedUsers"
)

// API defaults the flat summary resolves, so policies never have to know them.
const (
	// An unset ingress setting serves all traffic.
	defaultIngress = "INGRESS_TRAFFIC_ALL"
	// An unset VPC egress setting routes only private ranges through the VPC.
	defaultVPCEgress = "PRIVATE_RANGES_ONLY"
)

// ServiceResource identifies one Cloud Run service. It is input.service.
type ServiceResource struct {
	// Name is the service ID, the last segment of the resource name.
	Name      string `json:"name"`
	ProjectID string `json:"project_id"`
	Location  string `json:"location"`
	// ResourceName is projects/{project_id}/locations/{location}/services/{name},
	// always with the configured project ID, so it is stable whether the API
	// returns the project ID or number. It is the evidence identity.
	ResourceName string `json:"resource_name"`
	// APIName is the resource name exactly as the API returned it.
	APIName             string `json:"api_name"`
	UID                 string `json:"uid,omitempty"`
	URI                 string `json:"uri,omitempty"`
	FunctionalType      string `json:"functional_type,omitempty"`
	LatestReadyRevision string `json:"latest_ready_revision,omitempty"`
	CreateTime          string `json:"create_time,omitempty"`
	UpdateTime          string `json:"update_time,omitempty"`
}

type ServiceDataset struct {
	Service ServiceResource      `json:"service"`
	Context ServicePolicyContext `json:"service_context"`
}

// ServicePolicyContext is input.service_context: the flat summary policies
// read, plus the configuration it was derived from.
type ServicePolicyContext struct {
	Current             ServiceCurrent             `json:"current"`
	Labels              map[string]string          `json:"labels,omitempty"`
	Ingress             string                     `json:"ingress"`
	InvokerIAMDisabled  bool                       `json:"invoker_iam_disabled"`
	IAM                 ServiceIAM                 `json:"iam"`
	BinaryAuthorization ServiceBinaryAuthorization `json:"binary_authorization"`
	Template            ServiceTemplate            `json:"template"`
}

// ServiceCurrent is a flat summary of the service's posture, with API defaults
// already applied, so policies can compare one value instead of walking the
// raw configuration. Field names are the policy bundle's contract.
type ServiceCurrent struct {
	ServiceName string `json:"service_name"`
	ProjectID   string `json:"project_id"`
	Location    string `json:"location"`

	// Ingress is the effective ingress setting: unset reads as INGRESS_TRAFFIC_ALL.
	Ingress string `json:"ingress"`

	IsPublic           bool `json:"is_public"`
	InvokerIAMDisabled bool `json:"invoker_iam_disabled"`

	// ServiceAccount is empty when the revision runs as the project's default
	// service account.
	ServiceAccount    string `json:"service_account"`
	ServiceAccountSet bool   `json:"service_account_set"`

	UsesCMEK bool `json:"uses_cmek"`

	BinaryAuthorizationEnforced   bool `json:"binary_authorization_enforced"`
	BinaryAuthorizationBreakglass bool `json:"binary_authorization_breakglass"`

	VPCAccessConfigured bool `json:"vpc_access_configured"`
	// VPCEgress is the effective egress setting when VPC access is configured
	// (unset reads as PRIVATE_RANGES_ONLY), and empty when it is not.
	VPCEgress string `json:"vpc_egress"`

	// PlaintextEnvVars lists every env var set to a literal value. Values are
	// never collected; policies match on names.
	PlaintextEnvVars []EnvVarRef `json:"plaintext_env_vars"`
}

type EnvVarRef struct {
	Container string `json:"container"`
	Name      string `json:"name"`
}

type ServiceIAM struct {
	Bindings      []IAMBinding `json:"bindings,omitempty"`
	PublicMembers []string     `json:"public_members,omitempty"`
	PublicRoles   []string     `json:"public_roles,omitempty"`
}

type ServiceBinaryAuthorization struct {
	UseDefault              bool   `json:"use_default"`
	Policy                  string `json:"policy,omitempty"`
	BreakglassJustification string `json:"breakglass_justification,omitempty"`
}

type ServiceTemplate struct {
	ServiceAccount string             `json:"service_account,omitempty"`
	EncryptionKey  string             `json:"encryption_key,omitempty"`
	VPCAccess      ServiceVPCAccess   `json:"vpc_access"`
	Containers     []ServiceContainer `json:"containers,omitempty"`
}

type ServiceVPCAccess struct {
	Connector string `json:"connector,omitempty"`
	// NetworkInterfaces counts Direct VPC egress interfaces.
	NetworkInterfaces int `json:"network_interfaces"`
	// Egress is the raw setting; empty when unset.
	Egress string `json:"egress,omitempty"`
}

type ServiceContainer struct {
	Name  string       `json:"name,omitempty"`
	Image string       `json:"image"`
	Env   []ServiceEnv `json:"env,omitempty"`
}

// ServiceEnv describes where an env var's value comes from, never the value.
type ServiceEnv struct {
	Name string `json:"name"`
	// Source is "literal" (a plain value), "secret" (Secret Manager) or "none".
	Source        string `json:"source"`
	Secret        string `json:"secret,omitempty"`
	SecretVersion string `json:"secret_version,omitempty"`
}

// CollectServiceDatasets lists every Cloud Run service in each project, in the
// configured locations or else every Cloud Run location, and reads each
// service's IAM policy. A failure for one project, location or service is
// logged and returned joined with the others; everything else is still
// collected, including services listed before a listing failed.
func CollectServiceDatasets(ctx context.Context, logger hclog.Logger, api ServiceAPI, projectIDs []string, locations []string) ([]ServiceDataset, error) {
	datasets := make([]ServiceDataset, 0)
	var accumulatedErrors error

	for _, projectID := range projectIDs {
		projectLocations := locations
		if len(projectLocations) == 0 {
			listed, err := api.ListLocations(ctx, projectID)
			if err != nil {
				logger.Error("unable to list Cloud Run locations", "project_id", projectID, "error", err)
				accumulatedErrors = errors.Join(accumulatedErrors, fmt.Errorf("list Cloud Run locations in project %s: %w", projectID, err))
			}
			projectLocations = listed
		}

		for _, location := range projectLocations {
			services, err := api.ListServices(ctx, projectID, location)
			if err != nil {
				logger.Error("unable to list Cloud Run services", "project_id", projectID, "location", location, "error", err)
				accumulatedErrors = errors.Join(accumulatedErrors, fmt.Errorf("list Cloud Run services in project %s, location %s: %w", projectID, location, err))
			}

			for _, service := range services {
				if service == nil || service.GetName() == "" {
					continue
				}

				bindings, err := api.ServiceIAMBindings(ctx, service.GetName())
				if err != nil {
					logger.Error("unable to read Cloud Run service IAM policy", "project_id", projectID, "service", service.GetName(), "error", err)
					accumulatedErrors = errors.Join(accumulatedErrors, fmt.Errorf("read IAM policy for service %s: %w", service.GetName(), err))
					continue
				}

				datasets = append(datasets, ServiceDatasetFromAPI(projectID, location, service, bindings))
			}
		}
	}

	return datasets, accumulatedErrors
}

// ServiceDatasetFromAPI converts the Cloud Run view of a service into the
// policy input. It makes no API calls.
func ServiceDatasetFromAPI(projectID string, location string, service *runpb.Service, bindings []IAMBinding) ServiceDataset {
	serviceID := serviceIDFromName(service.GetName())
	iam := serviceIAM(bindings)

	binauthz := ServiceBinaryAuthorization{}
	if ba := service.GetBinaryAuthorization(); ba != nil {
		binauthz = ServiceBinaryAuthorization{
			UseDefault:              ba.GetUseDefault(),
			Policy:                  ba.GetPolicy(),
			BreakglassJustification: ba.GetBreakglassJustification(),
		}
	}

	template := serviceTemplate(service.GetTemplate())

	ingress := service.GetIngress().String()
	if service.GetIngress() == runpb.IngressTraffic_INGRESS_TRAFFIC_UNSPECIFIED {
		ingress = ""
	}
	effectiveIngress := ingress
	if effectiveIngress == "" {
		effectiveIngress = defaultIngress
	}

	vpcConfigured := template.VPCAccess.Connector != "" || template.VPCAccess.NetworkInterfaces > 0
	effectiveEgress := ""
	if vpcConfigured {
		effectiveEgress = template.VPCAccess.Egress
		if effectiveEgress == "" {
			effectiveEgress = defaultVPCEgress
		}
	}

	current := ServiceCurrent{
		ServiceName:                   serviceID,
		ProjectID:                     projectID,
		Location:                      location,
		Ingress:                       effectiveIngress,
		IsPublic:                      len(iam.PublicMembers) > 0,
		InvokerIAMDisabled:            service.GetInvokerIamDisabled(),
		ServiceAccount:                template.ServiceAccount,
		ServiceAccountSet:             strings.TrimSpace(template.ServiceAccount) != "",
		UsesCMEK:                      strings.TrimSpace(template.EncryptionKey) != "",
		BinaryAuthorizationEnforced:   binauthz.UseDefault || strings.TrimSpace(binauthz.Policy) != "",
		BinaryAuthorizationBreakglass: strings.TrimSpace(binauthz.BreakglassJustification) != "",
		VPCAccessConfigured:           vpcConfigured,
		VPCEgress:                     effectiveEgress,
		PlaintextEnvVars:              plaintextEnvVars(template.Containers),
	}

	functionalType := ""
	if service.GetFunctionalType() != runpb.FunctionalType_FUNCTIONAL_TYPE_UNSPECIFIED {
		functionalType = service.GetFunctionalType().String()
	}

	return ServiceDataset{
		Service: ServiceResource{
			Name:                serviceID,
			ProjectID:           projectID,
			Location:            location,
			ResourceName:        ServiceResourceName(projectID, location, serviceID),
			APIName:             service.GetName(),
			UID:                 service.GetUid(),
			URI:                 service.GetUri(),
			FunctionalType:      functionalType,
			LatestReadyRevision: service.GetLatestReadyRevision(),
			CreateTime:          formatTimestamp(service.GetCreateTime()),
			UpdateTime:          formatTimestamp(service.GetUpdateTime()),
		},
		Context: ServicePolicyContext{
			Current:             current,
			Labels:              service.GetLabels(),
			Ingress:             ingress,
			InvokerIAMDisabled:  service.GetInvokerIamDisabled(),
			IAM:                 iam,
			BinaryAuthorization: binauthz,
			Template:            template,
		},
	}
}

// ServiceResourceName is the service's full resource name with the configured
// project ID. It is the stable identity label of the service's evidence.
func ServiceResourceName(projectID string, location string, serviceID string) string {
	return "projects/" + projectID + "/locations/" + location + "/services/" + serviceID
}

func BuildServicePolicyInput(service ServiceDataset) (map[string]interface{}, error) {
	serviceValue, err := toInterfaceMap(service.Service)
	if err != nil {
		return nil, err
	}

	contextValue, err := toInterfaceMap(service.Context)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"service":         serviceValue,
		"service_context": contextValue,
	}, nil
}

func ServiceDisplayName(service ServiceDataset) string {
	return service.Service.Name + " (" + service.Service.Location + ")"
}

func serviceIDFromName(name string) string {
	if i := strings.LastIndex(name, "/"); i >= 0 {
		return name[i+1:]
	}
	return name
}

func serviceTemplate(template *runpb.RevisionTemplate) ServiceTemplate {
	result := ServiceTemplate{}
	if template == nil {
		return result
	}
	result.ServiceAccount = template.GetServiceAccount()
	result.EncryptionKey = template.GetEncryptionKey()

	if vpc := template.GetVpcAccess(); vpc != nil {
		result.VPCAccess = ServiceVPCAccess{
			Connector:         vpc.GetConnector(),
			NetworkInterfaces: len(vpc.GetNetworkInterfaces()),
		}
		if vpc.GetEgress() != runpb.VpcAccess_VPC_EGRESS_UNSPECIFIED {
			result.VPCAccess.Egress = vpc.GetEgress().String()
		}
	}

	for _, container := range template.GetContainers() {
		if container == nil {
			continue
		}
		entry := ServiceContainer{Name: container.GetName(), Image: container.GetImage()}
		for _, env := range container.GetEnv() {
			if env == nil {
				continue
			}
			entry.Env = append(entry.Env, serviceEnv(env))
		}
		result.Containers = append(result.Containers, entry)
	}
	return result
}

// serviceEnv records an env var's name and source. It never reads the value.
func serviceEnv(env *runpb.EnvVar) ServiceEnv {
	result := ServiceEnv{Name: env.GetName(), Source: "none"}
	switch env.GetValues().(type) {
	case *runpb.EnvVar_Value:
		result.Source = "literal"
	case *runpb.EnvVar_ValueSource:
		if ref := env.GetValueSource().GetSecretKeyRef(); ref != nil {
			result.Source = "secret"
			result.Secret = ref.GetSecret()
			result.SecretVersion = ref.GetVersion()
		}
	}
	return result
}

func plaintextEnvVars(containers []ServiceContainer) []EnvVarRef {
	refs := make([]EnvVarRef, 0)
	for _, container := range containers {
		for _, env := range container.Env {
			if env.Source == "literal" {
				refs = append(refs, EnvVarRef{Container: container.Name, Name: env.Name})
			}
		}
	}
	return refs
}

func serviceIAM(bindings []IAMBinding) ServiceIAM {
	result := ServiceIAM{Bindings: bindings}
	for _, binding := range bindings {
		for _, member := range binding.Members {
			if member != memberAllUsers && member != memberAllAuthenticatedUsers {
				continue
			}
			if !slices.Contains(result.PublicMembers, member) {
				result.PublicMembers = append(result.PublicMembers, member)
			}
			if !slices.Contains(result.PublicRoles, binding.Role) {
				result.PublicRoles = append(result.PublicRoles, binding.Role)
			}
		}
	}
	slices.Sort(result.PublicMembers)
	slices.Sort(result.PublicRoles)
	return result
}

func toInterfaceMap(value interface{}) (map[string]interface{}, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	decoded := make(map[string]interface{})
	if err := json.Unmarshal(data, &decoded); err != nil {
		return nil, err
	}
	return decoded, nil
}

func formatTimestamp(value *timestamppb.Timestamp) string {
	if value == nil || !value.IsValid() {
		return ""
	}
	t := value.AsTime()
	if t.IsZero() || t.Unix() == 0 {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
