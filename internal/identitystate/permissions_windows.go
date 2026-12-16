package identitystate

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows uses the account's directory ACL rather than POSIX mode bits.
func checkPermissions(_ string, _ os.FileInfo) error { return nil }

// A standard window of the same user must not be able to approve an
// administrator session. Protect the worker's local mTLS seed before writing
// it. The invitation and the remote SSH protocol carry neither this key nor
// any request to elevate.
func ReplaceControlKey(path string, data []byte, elevated bool) error {
	if !elevated {
		return Replace(path, data)
	}
	return replace(path, data, false, func(dir, _ string) (*os.File, error) {
		return createPrivateFile(filepath.Join(dir, ".peertty-state-"+rand.Text()), true)
	})
}

// CreatePrivateKeyFile creates a new, non-inheriting, owner-only SSH key file.
func CreatePrivateKeyFile(path string) (*os.File, error) {
	return createPrivateFile(path, false)
}

func createPrivateFile(path string, elevated bool) (*os.File, error) {
	fail := func(err error) (*os.File, error) {
		return nil, &os.PathError{Op: "create private key", Path: path, Err: err}
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fail(err)
	}
	sid := user.User.Sid.String()
	descriptor, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GA;;;" + sid + ")")
	if err != nil {
		return fail(err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fail(err)
	}
	attrs := windows.SecurityAttributes{SecurityDescriptor: descriptor}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	access := uint32(windows.GENERIC_WRITE)
	if elevated {
		access |= windows.WRITE_OWNER | windows.READ_CONTROL
	}
	handle, err := windows.CreateFile(name, access, 0, &attrs, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return fail(err)
	}
	if elevated {
		if err := protectAdminKey(handle); err != nil {
			windows.CloseHandle(handle)
			os.Remove(path)
			return fail(fmt.Errorf("无法保护管理员授权凭据: %w", err))
		}
	}
	return os.NewFile(uintptr(handle), path), nil
}

func protectAdminKey(h windows.Handle) error {
	// Only set the mandatory label. Setting a full SACL would need audit privileges.
	sd, err := windows.SecurityDescriptorFromString("S:(ML;;NWNR;;;HI)")
	if err != nil {
		return err
	}
	label, _, err := sd.SACL()
	if err != nil {
		return err
	}
	if err = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.LABEL_SECURITY_INFORMATION, nil, nil, nil, label); err != nil {
		return err
	}
	// Some filesystems ignore Windows security descriptors. Never write a
	// usable seed until the high-integrity read/write policy is observable.
	return checkAdminKey(h)
}

func checkAdminKey(h windows.Handle) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.LABEL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	acl, _, err := sd.SACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		return os.ErrPermission
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err = windows.GetAce(acl, 0, &ace); err != nil {
		return err
	}
	// SYSTEM_MANDATORY_LABEL_ACE has the same header, mask and SID layout.
	const mandatoryLabel, noWriteUp, noReadUp = 0x11, 1, 2
	if ace.Header.AceType != mandatoryLabel || ace.Mask&(noWriteUp|noReadUp) != noWriteUp|noReadUp ||
		!(*windows.SID)(unsafe.Pointer(&ace.SidStart)).IsWellKnown(windows.WinHighLabelSid) {
		return os.ErrPermission
	}
	return nil
}
