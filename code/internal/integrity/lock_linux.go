//go:build linux

package integrity

import (
	"fmt"
	"os"
	"syscall"
)

func noFollowFlags() int { return syscall.O_NOFOLLOW | syscall.O_NONBLOCK }
func Lock(root *os.Root, exclusive bool) (*os.File, error) {
	flags := os.O_RDONLY
	if exclusive {
		flags = os.O_RDWR
	}
	file, err := Regular(root, ".write.lock", flags)
	if err != nil {
		return nil, err
	}
	operation := syscall.LOCK_SH
	if exclusive {
		operation = syscall.LOCK_EX
	}
	if err = syscall.Flock(int(file.Fd()), operation|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, fmt.Errorf("%w: flock", ErrBusy)
	}
	return file, nil
}
