package main

import (
	"context"
	"fmt"
	"io"

	"github.com/patchseer/patchseer/internal/popup"
)

// cmdPopupTest shows one test pop-up, so pop-ups can be checked before the first real one. A click on
// it opens page, the report.
func cmdPopupTest(stdout, stderr io.Writer, page string, show func(context.Context, popup.Toast) (popup.Result, error)) int {
	r, err := show(context.Background(), popup.TestToast(page))
	switch r {
	case popup.Shown:
		fmt.Fprintln(stdout, "pop-up shown (Windows accepted it). Not on the screen? Look in the notification center (Windows key + N): Do not disturb keeps pop-ups there.")
		return 0
	case popup.TurnedOff, popup.AllTurnedOff:
		fmt.Fprintf(stderr, "%v. To turn them on: Settings > System > Notifications\n", err)
	default:
		fmt.Fprintf(stderr, "the test pop-up was not shown: %v\n", err)
	}
	return 3
}
