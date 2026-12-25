package popup

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

// AppIDKey is where AppID is registered, under HKEY_CURRENT_USER.
const AppIDKey = `Software\Classes\AppUserModelId\` + AppID

// showLimit bounds one pop-up: a Windows call that never returns must not hold the scan.
const showLimit = 30 * time.Second

// notInSettingsYet is what reading the setting gives before an ID's first pop-up, which is shown all
// the same (measured 2026-12-23): not a failure.
const notInSettingsYet = syscall.Errno(0x80070490)

// notifier is the part of Windows a pop-up needs, so a test can stand in for it.
type notifier interface {
	isRegistered() (bool, error)
	getSetting() (int32, error) // 0 on; 1-4 turned off for the program, the person, by policy, by manifest
	show(xml string) error
}

// Show shows t under AppID. Every result but Shown comes with an error of fixed text and a code.
func Show(ctx context.Context, t Toast) (Result, error) {
	xml, err := t.XML()
	if err != nil {
		return Failed, err
	}
	ctx, cancel := context.WithTimeout(ctx, showLimit)
	defer cancel()
	return within(ctx, func() (Result, error) { return deliver(realWindows{}, xml) })
}

// Ready says why a pop-up could not be shown now, "" when nothing stands in the way. It shows nothing.
func Ready() Result {
	ctx, cancel := context.WithTimeout(context.Background(), showLimit)
	defer cancel()
	r, _ := within(ctx, func() (Result, error) { return check(realWindows{}) })
	return r
}

func within(ctx context.Context, f func() (Result, error)) (Result, error) {
	type answer struct {
		r   Result
		err error
	}
	done := make(chan answer, 1)
	go func() {
		defer func() { // a crash in here costs the pop-up, not the scan
			if p := recover(); p != nil {
				done <- answer{Failed, errors.New("the pop-up crashed inside PatchSeer")}
			}
		}()
		r, err := f()
		done <- answer{r, err}
	}()
	select {
	case a := <-done:
		return a.r, a.err
	case <-ctx.Done():
		return Failed, errors.New("Windows did not answer in time")
	}
}

func check(w notifier) (Result, error) {
	switch ok, err := w.isRegistered(); {
	case err != nil:
		return Failed, err
	case !ok: // Windows would show it all the same, under a raw ID
		return NotRegistered, errors.New("PatchSeer is not registered for pop-ups: run patchseer install")
	}
	switch v, err := w.getSetting(); {
	case errors.Is(err, notInSettingsYet):
		return "", nil
	case err != nil:
		return Failed, err
	case v == 2:
		return AllTurnedOff, errors.New("all notifications are turned off in Windows (setting 2)")
	case v == 3:
		return BlockedByPolicy, errors.New("this PC's policy does not allow pop-ups (setting 3)")
	case v != 0:
		return TurnedOff, fmt.Errorf("pop-ups from PatchSeer are turned off in Windows (setting %d)", v)
	}
	return "", nil
}

func deliver(w notifier, xml string) (Result, error) {
	if r, err := check(w); r != "" {
		return r, err
	}
	if err := w.show(xml); err != nil {
		return Failed, err
	}
	return Shown, nil
}

// realWindows is this account's Windows.
type realWindows struct{}

func (realWindows) isRegistered() (bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, AppIDKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, k.Close()
}

func (realWindows) getSetting() (v int32, err error) {
	err = withNotifier(AppID, func(n *object) error { return n.call("Setting", 8, uintptr(unsafe.Pointer(&v))) })
	return v, err
}

func (realWindows) show(xml string) error {
	return withNotifier(AppID, func(n *object) error {
		toast, err := toastFrom(xml)
		if err != nil {
			return err
		}
		defer toast.release()
		if err := n.call("Show", 6, uintptr(unsafe.Pointer(toast))); err != nil {
			return err
		}
		time.Sleep(taken)
		return nil
	})
}
