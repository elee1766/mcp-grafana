package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	mcpgrafana "github.com/grafana/mcp-grafana"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

const (
	// DefaultVictoriaLogsLogLimit is the default number of log lines to return if not specified
	DefaultVictoriaLogsLogLimit = 10

	// MaxVictoriaLogsLogLimit is the maximum number of log lines that can be requested
	MaxVictoriaLogsLogLimit = 100

	// DefaultVictoriaLogsFieldValuesLimit is the default number of field values to return
	DefaultVictoriaLogsFieldValuesLimit = 100

	// DefaultVictoriaLogsStatsStepSeconds is the default step size for stats range queries
	DefaultVictoriaLogsStatsStepSeconds = 60
)

func newVictoriaLogsClient(ctx context.Context, uid string) (*Client, error) {
	// First check if the datasource exists
	_, err := getDatasourceByUID(ctx, GetDatasourceByUIDParams{UID: uid})
	if err != nil {
		return nil, err
	}

	cfg := mcpgrafana.GrafanaConfigFromContext(ctx)
	u := fmt.Sprintf("%s/api/datasources/proxy/uid/%s", strings.TrimRight(cfg.URL, "/"), uid)

	// Create custom transport with TLS configuration if available
	transport, err := mcpgrafana.BuildTransport(&cfg, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create custom transport: %w", err)
	}
	transport = NewAuthRoundTripper(transport, cfg.AccessToken, cfg.IDToken, cfg.APIKey, cfg.BasicAuth)
	transport = mcpgrafana.NewOrgIDRoundTripper(transport, cfg.OrgID)

	client := &Client{
		httpClient: &http.Client{
			Transport: mcpgrafana.NewUserAgentTransport(transport),
		},
		baseURL: u,
	}

	return client, nil
}

// parseNDJSON parses newline-delimited JSON (NDJSON) into a slice of maps.
// Each non-empty line is parsed as a separate JSON object.
func parseNDJSON(body []byte) ([]map[string]interface{}, error) {
	var results []map[string]interface{}
	for _, line := range bytes.Split(body, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var entry map[string]interface{}
		if err := json.Unmarshal(line, &entry); err != nil {
			continue // skip malformed lines
		}
		results = append(results, entry)
	}
	if results == nil {
		results = []map[string]interface{}{}
	}
	return results, nil
}

// victoriaLogsFieldResponse represents the response from VictoriaLogs field_names and field_values endpoints
type victoriaLogsFieldResponse struct {
	Values []string `json:"values"`
}

// QueryVictoriaLogsParams defines the parameters for querying VictoriaLogs
type QueryVictoriaLogsParams struct {
	DatasourceUID string `json:"datasourceUid" jsonschema:"required,description=The UID of the VictoriaLogs datasource to query"`
	Query         string `json:"query" jsonschema:"required,description=LogsQL query to execute (e.g. 'error'\\, '_stream:{app=\"nginx\"}'\\, 'event.type:api.request | stats count() requests')"`
	StartRFC3339  string `json:"startRfc3339,omitempty" jsonschema:"description=Optionally\\, the start time of the query in RFC3339 format (defaults to 1 hour ago)"`
	EndRFC3339    string `json:"endRfc3339,omitempty" jsonschema:"description=Optionally\\, the end time of the query in RFC3339 format (defaults to now)"`
	Limit         int    `json:"limit,omitempty" jsonschema:"default=10,description=Optionally\\, the maximum number of log lines to return (max: 100)"`
}

// QueryVictoriaLogsResult wraps the VictoriaLogs query result
type QueryVictoriaLogsResult struct {
	Data []map[string]interface{} `json:"data"`
}

// enforceVictoriaLogsLogLimit ensures a log limit value is within acceptable bounds
func enforceVictoriaLogsLogLimit(requestedLimit int) int {
	if requestedLimit <= 0 {
		return DefaultVictoriaLogsLogLimit
	}
	if requestedLimit > MaxVictoriaLogsLogLimit {
		return MaxVictoriaLogsLogLimit
	}
	return requestedLimit
}

// queryVictoriaLogs queries logs from a VictoriaLogs datasource using LogsQL
func queryVictoriaLogs(ctx context.Context, args QueryVictoriaLogsParams) (*QueryVictoriaLogsResult, error) {
	client, err := newVictoriaLogsClient(ctx, args.DatasourceUID)
	if err != nil {
		return nil, fmt.Errorf("creating VictoriaLogs client: %w", err)
	}

	startTime, endTime := getDefaultTimeRange(args.StartRFC3339, args.EndRFC3339)
	limit := enforceVictoriaLogsLogLimit(args.Limit)

	params := url.Values{}
	params.Add("query", args.Query)
	params.Add("start", startTime)
	params.Add("end", endTime)
	params.Add("limit", fmt.Sprintf("%d", limit))

	bodyBytes, err := client.makeRequest(ctx, "GET", "/select/logsql/query", params)
	if err != nil {
		return nil, fmt.Errorf("querying VictoriaLogs: %w", err)
	}

	entries, err := parseNDJSON(bodyBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing VictoriaLogs response: %w", err)
	}

	return &QueryVictoriaLogsResult{Data: entries}, nil
}

// QueryVictoriaLogs is a tool for querying logs from VictoriaLogs
var QueryVictoriaLogs = mcpgrafana.MustTool(
	"query_victorialogs",
	"Executes a LogsQL query against a VictoriaLogs datasource to retrieve log entries. Returns a list of log entries as JSON objects with arbitrary fields (e.g. _msg\\, _time\\, _stream). Defaults to the last hour and a limit of 10 entries. Supports full LogsQL syntax including filters\\, pipes\\, and stats. Use `list_victorialogs_field_names` and `list_victorialogs_field_values` to discover available fields before querying.",
	queryVictoriaLogs,
	mcp.WithTitleAnnotation("Query VictoriaLogs"),
	mcp.WithIdempotentHintAnnotation(true),
	mcp.WithReadOnlyHintAnnotation(true),
)

// ListVictoriaLogsFieldNamesParams defines the parameters for listing VictoriaLogs field names
type ListVictoriaLogsFieldNamesParams struct {
	DatasourceUID string `json:"datasourceUid" jsonschema:"required,description=The UID of the VictoriaLogs datasource to query"`
	Query         string `json:"query,omitempty" jsonschema:"description=LogsQL filter to scope results (default *)"`
	StartRFC3339  string `json:"startRfc3339,omitempty" jsonschema:"description=Optionally\\, the start time of the query in RFC3339 format (defaults to 1 hour ago)"`
	EndRFC3339    string `json:"endRfc3339,omitempty" jsonschema:"description=Optionally\\, the end time of the query in RFC3339 format (defaults to now)"`
}

// listVictoriaLogsFieldNames lists all field names in a VictoriaLogs datasource
func listVictoriaLogsFieldNames(ctx context.Context, args ListVictoriaLogsFieldNamesParams) ([]string, error) {
	client, err := newVictoriaLogsClient(ctx, args.DatasourceUID)
	if err != nil {
		return nil, fmt.Errorf("creating VictoriaLogs client: %w", err)
	}

	startTime, endTime := getDefaultTimeRange(args.StartRFC3339, args.EndRFC3339)

	params := url.Values{}
	query := args.Query
	if query == "" {
		query = "*"
	}
	params.Add("query", query)
	params.Add("start", startTime)
	params.Add("end", endTime)

	bodyBytes, err := client.makeRequest(ctx, "GET", "/select/logsql/field_names", params)
	if err != nil {
		return nil, fmt.Errorf("listing VictoriaLogs field names: %w", err)
	}

	var resp victoriaLogsFieldResponse
	if err := json.Unmarshal(bodyBytes, &resp); err != nil {
		return nil, fmt.Errorf("unmarshalling field names response (content: %s): %w", string(bodyBytes), err)
	}

	if resp.Values == nil {
		return []string{}, nil
	}

	return resp.Values, nil
}

// ListVictoriaLogsFieldNames is a tool for listing VictoriaLogs field names
var ListVictoriaLogsFieldNames = mcpgrafana.MustTool(
	"list_victorialogs_field_names",
	"Lists all field names present in logs matching a query within a VictoriaLogs datasource and time range. Returns a list of unique field name strings (e.g. [\"_msg\"\\, \"_time\"\\, \"event.type\"]). Defaults to the last hour if the time range is not provided.",
	listVictoriaLogsFieldNames,
	mcp.WithTitleAnnotation("List VictoriaLogs field names"),
	mcp.WithIdempotentHintAnnotation(true),
	mcp.WithReadOnlyHintAnnotation(true),
)

// ListVictoriaLogsFieldValuesParams defines the parameters for listing VictoriaLogs field values
type ListVictoriaLogsFieldValuesParams struct {
	DatasourceUID string `json:"datasourceUid" jsonschema:"required,description=The UID of the VictoriaLogs datasource to query"`
	FieldName     string `json:"fieldName" jsonschema:"required,description=The field name to retrieve values for (e.g. 'event.type'\\, 'resources.service.name')"`
	Query         string `json:"query,omitempty" jsonschema:"description=LogsQL filter to scope results (default *)"`
	StartRFC3339  string `json:"startRfc3339,omitempty" jsonschema:"description=Optionally\\, the start time of the query in RFC3339 format (defaults to 1 hour ago)"`
	EndRFC3339    string `json:"endRfc3339,omitempty" jsonschema:"description=Optionally\\, the end time of the query in RFC3339 format (defaults to now)"`
	Limit         int    `json:"limit,omitempty" jsonschema:"default=100,description=Optionally\\, the maximum number of field values to return"`
}

// listVictoriaLogsFieldValues lists all unique values for a specific field in a VictoriaLogs datasource
func listVictoriaLogsFieldValues(ctx context.Context, args ListVictoriaLogsFieldValuesParams) ([]string, error) {
	client, err := newVictoriaLogsClient(ctx, args.DatasourceUID)
	if err != nil {
		return nil, fmt.Errorf("creating VictoriaLogs client: %w", err)
	}

	startTime, endTime := getDefaultTimeRange(args.StartRFC3339, args.EndRFC3339)

	limit := args.Limit
	if limit <= 0 {
		limit = DefaultVictoriaLogsFieldValuesLimit
	}

	params := url.Values{}
	query := args.Query
	if query == "" {
		query = "*"
	}
	params.Add("query", query)
	params.Add("field", args.FieldName)
	params.Add("start", startTime)
	params.Add("end", endTime)
	params.Add("limit", fmt.Sprintf("%d", limit))

	bodyBytes, err := client.makeRequest(ctx, "GET", "/select/logsql/field_values", params)
	if err != nil {
		return nil, fmt.Errorf("listing VictoriaLogs field values: %w", err)
	}

	var resp victoriaLogsFieldResponse
	if err := json.Unmarshal(bodyBytes, &resp); err != nil {
		return nil, fmt.Errorf("unmarshalling field values response (content: %s): %w", string(bodyBytes), err)
	}

	if resp.Values == nil {
		return []string{}, nil
	}

	return resp.Values, nil
}

// ListVictoriaLogsFieldValues is a tool for listing VictoriaLogs field values
var ListVictoriaLogsFieldValues = mcpgrafana.MustTool(
	"list_victorialogs_field_values",
	"Retrieves all unique values for a specific field name within a VictoriaLogs datasource and time range. Returns a list of string values (e.g. for fieldName=\"event.type\"\\, might return [\"api.request\"\\, \"api.response\"]). Useful for discovering filter options. Defaults to the last hour if the time range is omitted.",
	listVictoriaLogsFieldValues,
	mcp.WithTitleAnnotation("List VictoriaLogs field values"),
	mcp.WithIdempotentHintAnnotation(true),
	mcp.WithReadOnlyHintAnnotation(true),
)

// QueryVictoriaLogsStatsParams defines the parameters for querying VictoriaLogs stats
type QueryVictoriaLogsStatsParams struct {
	DatasourceUID string `json:"datasourceUid" jsonschema:"required,description=The UID of the VictoriaLogs datasource to query"`
	Query         string `json:"query" jsonschema:"required,description=LogsQL query with a | stats pipe (e.g. 'event.type:api.request | stats sum(cost) total_cost')"`
	StartRFC3339  string `json:"startRfc3339,omitempty" jsonschema:"description=Optionally\\, the start time of the query in RFC3339 format (defaults to 1 hour ago)"`
	EndRFC3339    string `json:"endRfc3339,omitempty" jsonschema:"description=Optionally\\, the end time of the query in RFC3339 format (defaults to now)"`
	StepSeconds   int    `json:"stepSeconds,omitempty" jsonschema:"default=60,description=Step size in seconds for range queries (default 60)"`
	QueryType     string `json:"queryType,omitempty" jsonschema:"description=Query type: 'range' (default) or 'instant'. Range queries return values over a time window. Instant queries return a single value at one point in time."`
}

// QueryVictoriaLogsStatsResult wraps the VictoriaLogs stats query result
type QueryVictoriaLogsStatsResult struct {
	Data []LogEntry `json:"data"`
}

// queryVictoriaLogsStats executes a stats query against VictoriaLogs and returns Prometheus-compatible results
func queryVictoriaLogsStats(ctx context.Context, args QueryVictoriaLogsStatsParams) (*QueryVictoriaLogsStatsResult, error) {
	client, err := newVictoriaLogsClient(ctx, args.DatasourceUID)
	if err != nil {
		return nil, fmt.Errorf("creating VictoriaLogs client: %w", err)
	}

	startTime, endTime := getDefaultTimeRange(args.StartRFC3339, args.EndRFC3339)

	params := url.Values{}
	params.Add("query", args.Query)

	var endpoint string

	if args.QueryType == "instant" {
		endpoint = "/select/logsql/stats_query"
		params.Add("time", endTime)
	} else {
		endpoint = "/select/logsql/stats_query_range"
		params.Add("start", startTime)
		params.Add("end", endTime)

		step := args.StepSeconds
		if step <= 0 {
			step = DefaultVictoriaLogsStatsStepSeconds
		}
		params.Add("step", fmt.Sprintf("%ds", step))
	}

	bodyBytes, err := client.makeRequest(ctx, "GET", endpoint, params)
	if err != nil {
		return nil, fmt.Errorf("querying VictoriaLogs stats: %w", err)
	}

	// VictoriaLogs stats endpoints return Prometheus-compatible responses
	var queryResponse lokiQueryResponse
	if err := json.Unmarshal(bodyBytes, &queryResponse); err != nil {
		return nil, fmt.Errorf("unmarshalling stats response (content: %s): %w", string(bodyBytes), err)
	}

	if queryResponse.Status != "success" {
		return nil, fmt.Errorf("VictoriaLogs API returned unexpected response format: %s", string(bodyBytes))
	}

	// Parse results based on resultType, reusing the same logic as Loki
	var entries []LogEntry

	switch queryResponse.Data.ResultType {
	case "vector":
		var samples []LokiMetricSample
		if err := json.Unmarshal(queryResponse.Data.Result, &samples); err != nil {
			return nil, fmt.Errorf("parsing vector result: %w", err)
		}

		for _, sample := range samples {
			if len(sample.Value) >= 2 {
				ts, err := parseMetricTimestamp(sample.Value[0])
				if err != nil {
					continue
				}

				val, err := parseMetricValue(sample.Value[1])
				if err != nil {
					continue
				}

				entries = append(entries, LogEntry{
					Timestamp: ts,
					Value:     &val,
					Labels:    sample.Metric,
				})
			}
		}

	case "matrix":
		var samples []LokiMetricSample
		if err := json.Unmarshal(queryResponse.Data.Result, &samples); err != nil {
			return nil, fmt.Errorf("parsing matrix result: %w", err)
		}

		for _, sample := range samples {
			var metricValues []MetricValue
			for _, value := range sample.Values {
				if len(value) >= 2 {
					ts, err := parseMetricTimestamp(value[0])
					if err != nil {
						continue
					}

					val, err := parseMetricValue(value[1])
					if err != nil {
						continue
					}

					metricValues = append(metricValues, MetricValue{
						Timestamp: ts,
						Value:     val,
					})
				}
			}

			if len(metricValues) > 0 {
				entries = append(entries, LogEntry{
					Values: metricValues,
					Labels: sample.Metric,
				})
			}
		}

	default:
		return nil, fmt.Errorf("unsupported result type: %s", queryResponse.Data.ResultType)
	}

	if entries == nil {
		entries = []LogEntry{}
	}

	return &QueryVictoriaLogsStatsResult{Data: entries}, nil
}

// QueryVictoriaLogsStats is a tool for querying stats from VictoriaLogs
var QueryVictoriaLogsStats = mcpgrafana.MustTool(
	"query_victorialogs_stats",
	"Executes a LogsQL stats query against a VictoriaLogs datasource and returns Prometheus-compatible results. Use this for queries with `| stats` pipes to compute aggregations over time ranges. Supports both instant queries (single point) and range queries (time series). Defaults to range query with 60s step over the last hour.",
	queryVictoriaLogsStats,
	mcp.WithTitleAnnotation("Query VictoriaLogs stats"),
	mcp.WithIdempotentHintAnnotation(true),
	mcp.WithReadOnlyHintAnnotation(true),
)

// AddVictoriaLogsTools registers all VictoriaLogs tools with the MCP server
func AddVictoriaLogsTools(mcp *server.MCPServer) {
	QueryVictoriaLogs.Register(mcp)
	ListVictoriaLogsFieldNames.Register(mcp)
	ListVictoriaLogsFieldValues.Register(mcp)
	QueryVictoriaLogsStats.Register(mcp)
}
