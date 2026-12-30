package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/compliance-framework/agent/runner"
	"github.com/compliance-framework/agent/runner/proto"
	"github.com/compliance-framework/plugin-gcp-cloudrun/internal"
	"github.com/hashicorp/go-hclog"
	goplugin "github.com/hashicorp/go-plugin"
)

type CompliancePlugin struct {
	logger     hclog.Logger
	config     *internal.PluginConfig
	policyData map[string]interface{}
	// newCloudRunAPI creates the Cloud Run client. Tests replace it with a fake.
	newCloudRunAPI func(ctx context.Context) (internal.CloudRunAPI, error)
	// collectTimeout overrides defaultCollectTimeout in tests.
	collectTimeout time.Duration
}

const (
	defaultEvalTimeout = 10 * time.Minute
	// defaultCollectTimeout is shorter than defaultEvalTimeout so that if
	// collection runs out of time, what it did read can still be evaluated.
	defaultCollectTimeout = 8 * time.Minute
)

// defaultPolicyBundle maps policy paths to the service behavior when the agent
// config does not set policy_behavior. The agent matches it as a substring of
// each policy path, so it covers both the OCI reference
// (ghcr.io/compliance-framework/plugin-gcp-cloudrun-policies:...) and a local
// checkout of that repo.
const defaultPolicyBundle = "gcp-cloudrun-policies"

// serviceBehavior selects the policies that run against Cloud Run services.
const serviceBehavior = "service"

func newEvalContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), defaultEvalTimeout)
}

// Configure stores the plugin config and the agent-supplied policy data.
// policy_data is passed to every policy as data.<key>.
func (l *CompliancePlugin) Configure(req *proto.ConfigureRequest) (*proto.ConfigureResponse, error) {
	parsedConfig, err := internal.ParseConfig(req.GetConfig())
	if err != nil {
		return nil, err
	}
	l.config = parsedConfig

	if req.GetPolicyData() != nil {
		l.policyData = req.GetPolicyData().AsMap()
	} else {
		l.policyData = nil
	}

	return &proto.ConfigureResponse{}, nil
}

// Init registers the service subject template, plus any risk templates the
// policy bundles declare.
func (l *CompliancePlugin) Init(req *proto.InitRequest, apiHelper runner.ApiHelper) (*proto.InitResponse, error) {
	ctx := context.Background()
	return runner.InitWithSubjectsAndRisksFromPolicies(ctx, l.logger, req, apiHelper, buildSubjectTemplates())
}

// Eval collects every Cloud Run service in the configured projects, runs the
// service policies against each one and sends the evidence to the API. If
// anything could not be read or evaluated it reports FAILURE with the errors,
// after sending the evidence for the rest.
func (l *CompliancePlugin) Eval(request *proto.EvalRequest, apiHelper runner.ApiHelper) (*proto.EvalResponse, error) {
	if request == nil {
		return evalResult(errors.New("eval request is nil"))
	}
	if l.config == nil {
		return evalResult(errors.New("plugin is not configured"))
	}

	ctx, cancel := newEvalContext()
	defer cancel()

	policyPaths := servicePolicyPaths(request)
	if len(policyPaths) == 0 {
		return evalResult(nil)
	}

	newCloudRunAPI := l.newCloudRunAPI
	if newCloudRunAPI == nil {
		newCloudRunAPI = internal.NewCloudRunAPI
	}
	api, err := newCloudRunAPI(ctx)
	if err != nil {
		return evalResult(fmt.Errorf("failed to create Cloud Run client: %w", err))
	}

	collectTimeout := l.collectTimeout
	if collectTimeout == 0 {
		collectTimeout = defaultCollectTimeout
	}
	collectCtx, cancelCollect := context.WithTimeout(ctx, collectTimeout)
	defer cancelCollect()
	services, collectErr := internal.CollectServiceDatasets(collectCtx, l.logger, api, l.config.ProjectIDs, l.config.Locations)

	evaluateErr := internal.EvaluateServicePolicies(ctx, internal.EvaluationDependencies{
		Logger:       l.logger,
		ApiHelper:    apiHelper,
		PolicyData:   l.policyData,
		PolicyLabels: l.config.PolicyLabels,
	}, policyPaths, services)

	return evalResult(errors.Join(collectErr, evaluateErr))
}

// evalResult pairs an error with a FAILURE status, so a run can't report
// SUCCESS for something it never checked.
func evalResult(err error) (*proto.EvalResponse, error) {
	if err != nil {
		return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, err
	}
	return &proto.EvalResponse{Status: proto.ExecutionStatus_SUCCESS}, nil
}

// servicePolicyPaths returns the requested policy paths that apply to services.
func servicePolicyPaths(request *proto.EvalRequest) []string {
	return request.WithDefaultPolicyBehavior(map[string][]string{
		defaultPolicyBundle: {serviceBehavior},
	}).PolicyPathsForBehavior(serviceBehavior)
}

func main() {
	logger := hclog.New(&hclog.LoggerOptions{
		Level:      hclog.Debug,
		JSONFormat: true,
	})

	compliancePluginObj := &CompliancePlugin{
		logger: logger,
	}
	logger.Debug("Initiating GCP Cloud Run plugin")

	goplugin.Serve(&goplugin.ServeConfig{
		HandshakeConfig: runner.HandshakeConfig,
		Plugins: map[string]goplugin.Plugin{
			"runner": &runner.RunnerV2GRPCPlugin{
				Impl: compliancePluginObj,
			},
		},
		GRPCServer: goplugin.DefaultGRPCServer,
	})
}
