//go:build !windows

package hunt

import "io/fs"

func hiddenByAttribute(fs.FileInfo) bool { return false }
