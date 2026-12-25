package main

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/popup"
)

func TestPopupTestCommand(t *testing.T) {
	page := filepath.Join(t.TempDir(), "report.html")
	for _, c := range []struct {
		result popup.Result
		err    error
		code   int
		want   string
	}{
		{popup.Shown, nil, 0, "pop-up shown"},
		{popup.TurnedOff, errors.New("turned off in Windows (setting 1)"), 3, "Settings > System > Notifications"},
		{popup.AllTurnedOff, errors.New("all notifications are turned off"), 3, "Settings > System > Notifications"},
		{popup.BlockedByPolicy, errors.New("this PC's policy does not allow pop-ups"), 3, "policy"},
		{popup.NotRegistered, errors.New("run patchseer install"), 3, "run patchseer install"},
		{popup.Failed, errors.New("Show: 0x1"), 3, "0x1"},
		{popup.Unsupported, errors.New("pop-ups need Windows"), 3, "need Windows"},
	} {
		var out, errb bytes.Buffer
		var got []popup.Toast
		code := cmdPopupTest(&out, &errb, page, func(_ context.Context, toast popup.Toast) (popup.Result, error) {
			got = append(got, toast)
			return c.result, c.err
		})
		if code != c.code || !strings.Contains(out.String()+errb.String(), c.want) || (code == 0) != (errb.Len() == 0) {
			t.Errorf("%s: exit %d, %q %q", c.result, code, out.String(), errb.String())
		}
		if len(got) != 1 || got[0] != popup.TestToast(page) {
			t.Errorf("%s: showed %+v", c.result, got)
		}
	}
}
