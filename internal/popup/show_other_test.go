//go:build !windows

package popup

import (
	"context"
	"testing"
)

func TestShowOffWindowsIsUnsupported(t *testing.T) {
	if r, _ := Show(context.Background(), TestToast(page)); r != Unsupported {
		t.Errorf("Show = %q", r)
	}
	if r := Ready(); r != Unsupported {
		t.Errorf("Ready = %q", r)
	}
}
