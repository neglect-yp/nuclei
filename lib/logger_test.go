package nuclei_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	nuclei "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

type sdkLogOutput struct {
	mu   sync.Mutex
	text strings.Builder
}

func (out *sdkLogOutput) Write(data []byte, _ levels.Level) {
	out.mu.Lock()
	defer out.mu.Unlock()
	out.text.Write(data)
	out.text.WriteByte('\n')
}

func (out *sdkLogOutput) String() string {
	out.mu.Lock()
	defer out.mu.Unlock()
	return out.text.String()
}

func (out *sdkLogOutput) logger() *gologger.Logger {
	logger := &gologger.Logger{}
	logger.SetWriter(out)
	logger.SetFormatter(formatter.NewCLI(true))
	logger.SetMaxLevel(levels.LevelVerbose)
	return logger
}

// useDefaultLogger swaps the process-wide logger, as an embedding application
// that never calls WithLogger would configure it.
func useDefaultLogger(t *testing.T, logger *gologger.Logger) {
	t.Helper()
	previous := gologger.DefaultLogger
	gologger.DefaultLogger = logger
	t.Cleanup(func() { gologger.DefaultLogger = previous })
}

func scanSDKMatchTemplate(t *testing.T, target string, options ...nuclei.NucleiSDKOptions) {
	t.Helper()
	engine, err := nuclei.NewNucleiEngineCtx(t.Context(), append(options,
		nuclei.DisableUpdateCheck(),
		nuclei.WithTemplatesOrWorkflows(nuclei.TemplateSources{Templates: []string{writeSDKMatchTemplate(t)}}),
	)...)
	require.NoError(t, err)
	t.Cleanup(engine.Close)
	engine.LoadTargets([]string{target}, false)
	require.NoError(t, engine.ExecuteCallbackWithCtx(t.Context()))
}

func TestWithLoggerReceivesProtocolLogs(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	var global, logs sdkLogOutput
	useDefaultLogger(t, global.logger())

	scanSDKMatchTemplate(t, server.URL, nuclei.WithOptions(types.DefaultOptions()), nuclei.WithLogger(logs.logger()))

	require.Contains(t, logs.String(), "[sdk-callback-match] Sent HTTP request to "+server.URL)
	require.NotContains(t, global.String(), server.URL)
}

func TestDefaultLoggerReceivesProtocolLogs(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	tests := map[string]func() []nuclei.NucleiSDKOptions{
		"engine defaults": func() []nuclei.NucleiSDKOptions { return nil },
		"default options": func() []nuclei.NucleiSDKOptions {
			return []nuclei.NucleiSDKOptions{nuclei.WithOptions(types.DefaultOptions())}
		},
		"options without a logger": func() []nuclei.NucleiSDKOptions {
			options := types.DefaultOptions()
			options.Logger = nil
			return []nuclei.NucleiSDKOptions{nuclei.WithOptions(options)}
		},
	}
	for name, options := range tests {
		t.Run(name, func(t *testing.T) {
			var logs sdkLogOutput
			useDefaultLogger(t, logs.logger())

			scanSDKMatchTemplate(t, server.URL, options()...)

			require.Contains(t, logs.String(), "[sdk-callback-match] Sent HTTP request to "+server.URL)
		})
	}
}

func TestVerbosityKeepsDefaultLoggerLevel(t *testing.T) {
	var logs sdkLogOutput
	logger := logs.logger()
	logger.SetMaxLevel(levels.LevelInfo)
	useDefaultLogger(t, logger)

	engine, err := nuclei.NewNucleiEngineCtx(t.Context(),
		nuclei.DisableUpdateCheck(),
		nuclei.WithVerbosity(nuclei.VerbosityOptions{Verbose: true}),
	)
	require.NoError(t, err)
	t.Cleanup(engine.Close)

	logger.Verbose().Msg("verbose-probe")
	require.NotContains(t, logs.String(), "verbose-probe")
}

func TestWithOptionsAfterWithLoggerUsesOptionsLogger(t *testing.T) {
	var first, second sdkLogOutput
	options := types.DefaultOptions()
	options.Logger = second.logger()

	engine, err := nuclei.NewNucleiEngineCtx(t.Context(),
		nuclei.DisableUpdateCheck(),
		nuclei.WithLogger(first.logger()),
		nuclei.WithOptions(options),
	)
	require.NoError(t, err)
	t.Cleanup(engine.Close)

	require.Same(t, options.Logger, engine.Logger)
}

func TestThreadSafeWithLoggerPerExecution(t *testing.T) {
	first := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(first.Close)
	second := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(second.Close)
	var inherited, override sdkLogOutput
	engine, err := nuclei.NewThreadSafeNucleiEngineCtx(t.Context(),
		nuclei.DisableUpdateCheck(),
		nuclei.WithTemplatesOrWorkflows(nuclei.TemplateSources{Templates: []string{writeSDKMatchTemplate(t)}}),
		nuclei.WithLogger(inherited.logger()),
	)
	require.NoError(t, err)
	t.Cleanup(engine.Close)

	complete := make(chan error, 2)
	go func() { complete <- engine.ExecuteNucleiWithOptsCtx(t.Context(), []string{first.URL}) }()
	go func() {
		complete <- engine.ExecuteNucleiWithOptsCtx(t.Context(), []string{second.URL}, nuclei.WithLogger(override.logger()))
	}()
	require.NoError(t, <-complete)
	require.NoError(t, <-complete)

	require.Contains(t, inherited.String(), "Sent HTTP request to "+first.URL)
	require.NotContains(t, inherited.String(), second.URL)
	require.Contains(t, override.String(), "Sent HTTP request to "+second.URL)
	require.NotContains(t, override.String(), first.URL)
}
