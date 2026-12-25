//go:build !windows

package popup

import (
	"context"
	"errors"
)

// Show does nothing off Windows.
func Show(context.Context, Toast) (Result, error) {
	return Unsupported, errors.New("pop-ups need Windows")
}

// Ready says why a pop-up could not be shown now.
func Ready() Result { return Unsupported }
