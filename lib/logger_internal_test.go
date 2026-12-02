package nuclei

import (
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/stretchr/testify/require"
)

func TestInteractshLogger(t *testing.T) {
	t.Run("defaults to the engine logger", func(t *testing.T) {
		engineLogger := &gologger.Logger{}
		engine, err := NewNucleiEngineCtx(t.Context(), DisableUpdateCheck(), WithLogger(engineLogger))
		require.NoError(t, err)
		t.Cleanup(engine.Close)

		require.Same(t, engineLogger, engine.interactshOpts.Logger)
	})

	t.Run("keeps the one set through WithInteractshOptions", func(t *testing.T) {
		engineLogger, interactshLogger := &gologger.Logger{}, &gologger.Logger{}
		options := interactsh.DefaultOptions(nil, nil, nil)
		options.Logger = interactshLogger
		engine, err := NewNucleiEngineCtx(t.Context(),
			DisableUpdateCheck(),
			WithInteractshOptions(InteractshOpts(*options)),
			WithLogger(engineLogger),
		)
		require.NoError(t, err)
		t.Cleanup(engine.Close)

		require.Same(t, interactshLogger, engine.interactshOpts.Logger)
	})
}
