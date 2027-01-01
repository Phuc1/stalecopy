package hunt

import (
	"io/fs"
	"syscall"
)

func hiddenByAttribute(in fs.FileInfo) bool {
	d, ok := in.Sys().(*syscall.Win32FileAttributeData)
	const both = syscall.FILE_ATTRIBUTE_HIDDEN | syscall.FILE_ATTRIBUTE_SYSTEM
	return ok && d.FileAttributes&both == both
}
