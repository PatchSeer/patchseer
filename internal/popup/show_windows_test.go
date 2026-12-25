package popup

import (
	"context"
	"errors"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type fakeWindows struct {
	registered bool
	regErr     error
	setting    int32
	setErr     error
	showErr    error
	shown      []string
}

func (f *fakeWindows) isRegistered() (bool, error) { return f.registered, f.regErr }
func (f *fakeWindows) getSetting() (int32, error)  { return f.setting, f.setErr }
func (f *fakeWindows) show(xml string) error {
	if f.showErr != nil {
		return f.showErr
	}
	f.shown = append(f.shown, xml)
	return nil
}

func TestShowReportsTheNotifierSetting(t *testing.T) {
	firstUse := syscall.Errno(0x80070490)
	for _, c := range []struct {
		name  string
		w     fakeWindows
		show  Result
		ready Result
		shown int
	}{
		{"on", fakeWindows{registered: true}, Shown, "", 1},
		{"off for PatchSeer", fakeWindows{registered: true, setting: 1}, TurnedOff, TurnedOff, 0},
		{"off for the person", fakeWindows{registered: true, setting: 2}, AllTurnedOff, AllTurnedOff, 0},
		{"off by policy", fakeWindows{registered: true, setting: 3}, BlockedByPolicy, BlockedByPolicy, 0},
		{"off by manifest", fakeWindows{registered: true, setting: 4}, TurnedOff, TurnedOff, 0},
		// Measured 2026-12-23: an ID's first pop-up is shown although its setting cannot be read yet.
		{"first use", fakeWindows{registered: true, setErr: firstUse}, Shown, "", 1},
		{"setting unreadable", fakeWindows{registered: true, setErr: errors.New("x")}, Failed, Failed, 0},
		{"not registered", fakeWindows{}, NotRegistered, NotRegistered, 0},
		{"key unreadable", fakeWindows{regErr: errors.New("x")}, Failed, Failed, 0},
		{"refused", fakeWindows{registered: true, showErr: errors.New("x")}, Failed, "", 0},
	} {
		w := c.w
		if got, err := deliver(&w, "<toast/>"); got != c.show || len(w.shown) != c.shown || (err == nil) != (got == Shown) {
			t.Errorf("%s: %q (%v), %d shown", c.name, got, err, len(w.shown))
		}
		w = c.w
		if got, _ := check(&w); got != c.ready || len(w.shown) != 0 {
			t.Errorf("%s: ready %q, %d shown", c.name, got, len(w.shown))
		}
	}
}

func TestShowRefusesABadPageBeforeAskingWindows(t *testing.T) {
	if r, err := Show(context.Background(), TestToast("report.html")); r != Failed || err == nil {
		t.Errorf("%q %v", r, err)
	}
}

// A Windows call that never returns must not hold the scan.
func TestAHungPopupIsGivenUp(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	release := make(chan struct{})
	defer close(release)
	if r, err := within(ctx, func() (Result, error) { <-release; return Shown, nil }); r != Failed || err == nil {
		t.Errorf("%q %v", r, err)
	}
}

// The exception must recognise the error as the real calls give it, wrapped with its name and code.
func TestFirstUseIsRecognisedInARealError(t *testing.T) {
	if err := result("Setting", 0x80070490); !errors.Is(err, notInSettingsYet) {
		t.Errorf("%v is not recognised", err)
	}
	if err := result("Setting", 0x80070005); errors.Is(err, notInSettingsYet) {
		t.Errorf("%v is taken for a first use", err)
	}
}

// A crash inside a pop-up must cost the pop-up, never the scan and its status.json.
func TestAPanicIsAFailedPopup(t *testing.T) {
	r, err := within(context.Background(), func() (Result, error) { panic("planted") })
	if r != Failed || err == nil {
		t.Errorf("%q %v", r, err)
	}
}

//go:noinline
func atDepth(n int, f func()) {
	var pad [64]byte
	pad[n%len(pad)] = 1
	if n > 0 {
		atDepth(n-1, f)
	} else {
		f()
	}
	_ = pad
}

// Windows answers by writing to an address on the caller's stack, and Go moves a stack that grows. An
// answer written to the old place is lost, and lands in memory that is no longer ours (review,
// 2026-12-23: 81 of 2000 lost). SHStrDupW stands in for a method: it writes through its second argument.
func TestWindowsAnswersArriveWhereverTheStackIs(t *testing.T) {
	dup := windows.NewLazySystemDLL("shlwapi.dll").NewProc("SHStrDupW")
	if err := dup.Find(); err != nil {
		t.Skip(err)
	}
	const calls = 4000
	lost := 0
	for i := range calls {
		answered := make(chan bool)
		go func() {
			atDepth(i%400, func() {
				o := &object{methods: &[16]uintptr{dup.Addr()}}
				var got *object
				err := o.call("SHStrDupW", 0, uintptr(unsafe.Pointer(&got)))
				windows.CoTaskMemFree(unsafe.Pointer(got))
				answered <- err == nil && got != nil
			})
		}()
		if !<-answered {
			lost++
		}
	}
	if lost > 0 {
		t.Errorf("%d of %d answers lost", lost, calls)
	}
}
