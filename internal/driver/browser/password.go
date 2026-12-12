package browser

import (
	"context"
	"fmt"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

var _ driver.PasswordSetter = (*Driver)(nil)

// SetPassword implements driver.PasswordSetter. The password is part of the
// container's configuration, so the browser container is recreated (the
// browser session is lost; browsers are disposable).
func (d *Driver) SetPassword(ctx context.Context, spec *agentv1.DeviceSpec) error {
	if err := d.docker.RemoveContainer(ctx, driver.DomainName(spec.DeviceId)); err != nil {
		return fmt.Errorf("browser: remove container: %w", err)
	}
	return d.Ensure(ctx, spec, func(agentv1.DeviceState, string) {})
}
