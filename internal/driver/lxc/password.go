package lxc

import (
	"context"
	"errors"
	"fmt"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

var _ driver.PasswordSetter = (*Driver)(nil)

// SetPassword implements driver.PasswordSetter with chpasswd inside the
// instance. The password is passed in the environment, so it never shows up
// in a process' arguments (printf is a shell builtin).
func (d *Driver) SetPassword(ctx context.Context, spec *agentv1.DeviceSpec) error {
	user, password := credentials(spec)
	if password == "" {
		return errors.New("lxc: the device spec has no password")
	}
	code, err := d.incus.exec(ctx, driver.DomainName(spec.DeviceId),
		[]string{"/bin/sh", "-c", `printf '%s:%s\n' "$TB_USER" "$TB_PASSWORD" | chpasswd`},
		map[string]string{"TB_USER": user, "TB_PASSWORD": password})
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("lxc: chpasswd for %s exited with code %d", user, code)
	}
	return nil
}
