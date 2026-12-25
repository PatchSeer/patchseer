package popup

import (
	"fmt"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The pop-up is shown by calling Windows' own notification interface (WinRT) through combase.dll:
// no child process, no added module. Measured on 2026-12-23 (decision log).

var (
	combase               = windows.NewLazySystemDLL("combase.dll")
	roInitialize          = combase.NewProc("RoInitialize")
	roUninitialize        = combase.NewProc("RoUninitialize")
	roActivateInstance    = combase.NewProc("RoActivateInstance")
	roGetFactory          = combase.NewProc("RoGetActivationFactory")
	windowsCreateString   = combase.NewProc("WindowsCreateString")
	windowsDeleteString   = combase.NewProc("WindowsDeleteString")
	iidXMLDocument        = guid("{f7f3a506-1e87-42d6-bcfb-b8c809fa5494}")
	iidXMLDocumentIO      = guid("{6cd0e74e-ee65-4489-9ebf-ca43e87ba637}")
	iidToastFactory       = guid("{04124b20-82c6-4229-b109-fd9ed4662b53}")
	iidToastManagerStatic = guid("{50ac103f-d235-4598-bbef-98fe4d1a3ad4}")
)

func guid(s string) windows.GUID {
	g, err := windows.GUIDFromString(s)
	if err != nil {
		panic(err)
	}
	return g
}

// object is a COM object: a pointer to a table of its methods. Every WinRT interface starts with six
// (three of IUnknown, three of IInspectable), so its own methods start at 6.
type object struct{ methods *[16]uintptr }

// call runs one method. Callers pass addresses as numbers, which Go would not follow when it moves a
// growing stack: the line below keeps what they point at on the heap until the call returns.
//
//go:uintptrescapes
func (o *object) call(what string, method int, args ...uintptr) error {
	hr, _, _ := syscall.SyscallN(o.methods[method], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	return result(what, hr)
}

func (o *object) as(what string, iid *windows.GUID) (*object, error) {
	var got *object
	err := o.call(what, 0, uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&got)))
	return got, err
}

func (o *object) release() {
	if o != nil {
		_, _, _ = syscall.SyscallN(o.methods[2], uintptr(unsafe.Pointer(o)))
	}
}

func result(what string, hr uintptr) error {
	if int32(hr) < 0 {
		return fmt.Errorf("%s: 0x%08x %w", what, uint32(hr), syscall.Errno(uint32(hr)))
	}
	return nil
}

// newHString makes the string form WinRT takes; release it with deleteHString.
func newHString(s string) (uintptr, error) {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return 0, err
	}
	var h uintptr
	hr, _, _ := windowsCreateString.Call(uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&h)))
	return h, result("WindowsCreateString", hr)
}

func deleteHString(h uintptr) { _, _, _ = windowsDeleteString.Call(h) }

func factory(class string, iid *windows.GUID) (*object, error) {
	h, err := newHString(class)
	if err != nil {
		return nil, err
	}
	defer deleteHString(h)
	var got *object
	hr, _, _ := roGetFactory.Call(h, uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&got)))
	return got, result("factory "+class, hr)
}

// taken is how long the program stays after a pop-up is handed over: Windows takes it in the background.
const taken = 2 * time.Second

// withNotifier runs f with Windows' notifier for id. All WinRT work of one call stays on one thread.
func withNotifier(id string, f func(notifier *object) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if hr, _, _ := roInitialize.Call(1); int32(hr) < 0 { // 1: multithreaded
		return result("RoInitialize", hr)
	}
	defer func() { _, _, _ = roUninitialize.Call() }()
	manager, err := factory("Windows.UI.Notifications.ToastNotificationManager", &iidToastManagerStatic)
	if err != nil {
		return err
	}
	defer manager.release()
	sender, err := newHString(id)
	if err != nil {
		return err
	}
	defer deleteHString(sender)
	var notifier *object
	if err := manager.call("CreateToastNotifierWithId", 7, sender, uintptr(unsafe.Pointer(&notifier))); err != nil {
		return err
	}
	defer notifier.release()
	return f(notifier)
}

// toastFrom makes Windows' pop-up object from its XML.
func toastFrom(xml string) (*object, error) {
	class, err := newHString("Windows.Data.Xml.Dom.XmlDocument")
	if err != nil {
		return nil, err
	}
	defer deleteHString(class)
	var inspectable *object
	hr, _, _ := roActivateInstance.Call(class, uintptr(unsafe.Pointer(&inspectable)))
	if err := result("RoActivateInstance", hr); err != nil {
		return nil, err
	}
	defer inspectable.release()
	loader, err := inspectable.as("IXmlDocumentIO", &iidXMLDocumentIO)
	if err != nil {
		return nil, err
	}
	defer loader.release()
	text, err := newHString(xml)
	if err != nil {
		return nil, err
	}
	defer deleteHString(text)
	if err := loader.call("LoadXml", 6, text); err != nil {
		return nil, err
	}
	doc, err := inspectable.as("IXmlDocument", &iidXMLDocument)
	if err != nil {
		return nil, err
	}
	defer doc.release()
	toasts, err := factory("Windows.UI.Notifications.ToastNotification", &iidToastFactory)
	if err != nil {
		return nil, err
	}
	defer toasts.release()
	var toast *object
	err = toasts.call("CreateToastNotification", 6, uintptr(unsafe.Pointer(doc)), uintptr(unsafe.Pointer(&toast)))
	return toast, err
}
