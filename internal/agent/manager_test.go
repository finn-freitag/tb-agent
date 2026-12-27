package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

// flakyDriver is a fakeDriver whose next Ensure can be made to fail.
type flakyDriver struct {
	*fakeDriver
	failNext error
	ensures  int
}

func (f *flakyDriver) Ensure(ctx context.Context, s *agentv1.DeviceSpec, r driver.Reporter) error {
	f.ensures++
	if err := f.failNext; err != nil {
		f.failNext = nil
		return err
	}
	return f.fakeDriver.Ensure(ctx, s, r)
}

// A start that fails once after the device was already ensured must be
// retried: the device used to stay FAILED forever, even if it was running.
func TestRetryAfterFailedRestart(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	drv := &flakyDriver{fakeDriver: &fakeDriver{devs: map[string]agentv1.DeviceState{}, disk: map[string]string{}}}
	m := NewManager(log, map[string]driver.Driver{"flaky": drv}, nopLicenses{}, newStore(t.TempDir()), NewForwarder("127.0.0.1", nil, log))
	m.ctx = ctx
	// No worker: the test drives the reconcile steps itself.
	d := m.newDevice("dev-1", "flaky")
	d.spec = &agentv1.DeviceSpec{DeviceId: "dev-1", Hostname: "box", Driver: "flaky", Revision: 1,
		Power: agentv1.PowerState_POWER_STATE_RUNNING, Template: &agentv1.TemplateSpec{Id: "t", Readiness: "none"}}
	expect := func(when string, state agentv1.DeviceState, ensures int) {
		t.Helper()
		if d.status.GetState() != state || drv.ensures != ensures {
			t.Fatalf("%s: state %v, %d Ensure calls; want %v, %d", when, d.status.GetState(), drv.ensures, state, ensures)
		}
	}
	m.step(ctx, d)
	expect("first start", agentv1.DeviceState_DEVICE_STATE_RUNNING, 1)

	// The device stops; something else starts it while the agent does, too.
	drv.devs["dev-1"] = agentv1.DeviceState_DEVICE_STATE_STOPPED
	m.refresh(ctx, d)
	expect("stopped", agentv1.DeviceState_DEVICE_STATE_STOPPED, 1)
	drv.failNext = errors.New("The instance is already running")
	m.step(ctx, d)
	drv.devs["dev-1"] = agentv1.DeviceState_DEVICE_STATE_RUNNING
	expect("failed start", agentv1.DeviceState_DEVICE_STATE_FAILED, 2)

	m.step(ctx, d)
	expect("within the backoff", agentv1.DeviceState_DEVICE_STATE_FAILED, 2)

	d.retryAt = time.Now().Add(-time.Second)
	m.step(ctx, d)
	expect("retry", agentv1.DeviceState_DEVICE_STATE_RUNNING, 3)
	if !d.retryAt.IsZero() || d.failures != 0 || !d.status.Ready {
		t.Fatalf("not recovered: retryAt %v, failures %d, ready %v", d.retryAt, d.failures, d.status.Ready)
	}
}
