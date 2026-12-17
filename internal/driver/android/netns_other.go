//go:build !linux

package android

import (
	"errors"
	"net"
	"os"
)

func openNetns(int) (*os.File, error) { return nil, errors.New("network namespaces need Linux") }

func dialInNetns(*os.File, string) (net.Conn, error) {
	return nil, errors.New("network namespaces need Linux")
}
