//go:build linux

package main

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func mlockall() error {
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &limit); err != nil {
		return fmt.Errorf("read the memory lock limit: %w", err)
	}

	if limit.Cur != unix.RLIM_INFINITY {
		capable, err := hasIPCLock()
		if err != nil {
			return err
		}

		if !capable {
			return fmt.Errorf("the memory lock limit is %d bytes and the process lacks CAP_IPC_LOCK", limit.Cur)
		}
	}

	if err := unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE); err != nil {
		return fmt.Errorf("lock memory: %w", err)
	}

	return nil
}

func hasIPCLock() (bool, error) {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}

	var data [2]unix.CapUserData
	if err := unix.Capget(&header, &data[0]); err != nil {
		return false, fmt.Errorf("read the process capabilities: %w", err)
	}

	return data[0].Effective&(1<<unix.CAP_IPC_LOCK) != 0, nil
}
