package nuclei

import (
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/stretchr/testify/require"
)

func TestWithLoggerKeepsInteractshLogger(t *testing.T) {
	engineLogger, interactshLogger := &gologger.Logger{}, &gologger.Logger{}
	interactshOptions := interactsh.DefaultOptions(nil, nil, nil)
	interactshOptions.Logger = interactshLogger
	engine, err := NewNucleiEngineCtx(t.Context(),
		DisableUpdateCheck(),
		WithInteractshOptions(InteractshOpts(*interactshOptions)),
		WithLogger(engineLogger),
	)
	require.NoError(t, err)
	t.Cleanup(engine.Close)
	require.Same(t, engineLogger, engine.Logger)
	require.Same(t, interactshLogger, engine.interactshOpts.Logger)
}

func TestWithLoggerSetsDefaultInteractshLogger(t *testing.T) {
	engineLogger := &gologger.Logger{}
	engine, err := NewNucleiEngineCtx(t.Context(), DisableUpdateCheck(), WithLogger(engineLogger))
	require.NoError(t, err)
	t.Cleanup(engine.Close)
	require.Same(t, engineLogger, engine.interactshOpts.Logger)
}
