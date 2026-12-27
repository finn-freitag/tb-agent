// Package driver defines the interface every device backend implements and
// the registry the agent uses to instantiate enabled drivers from its config.
//
// Ownership: the agent core (internal/agent) owns the control stream, port
// forwarding (public_port -> internal_ip:internal_port), readiness checks and
// license key leasing. Drivers only create, run, stop and destroy devices.
package driver

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"sync"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"gopkg.in/yaml.v3"
)

// Driver is a device backend (libvirt, docker-qemu, lxc, android, orchard, usb-phone).
//
// All methods must be safe for concurrent use for different device IDs. The
// agent core never calls Ensure/Destroy concurrently for the same device ID.
type Driver interface {
	// Name returns the driver name as used in configs and the protocol, e.g. "libvirt".
	Name() string

	// Capabilities reports what this driver can do on this host right now.
	Capabilities(ctx context.Context) *agentv1.DriverCapabilities

	// Ensure converges the actual device to the spec: create it if it does not
	// exist (fetch image, create disk, provision guest), then start or stop it
	// according to spec.Power. Must be idempotent: calling it again with the
	// same spec is a cheap no-op. Long running; report progress through report.
	// Resource changes on existing devices are not Ensure's job: drivers
	// implementing Resizer get them through Resize.
	Ensure(ctx context.Context, spec *agentv1.DeviceSpec, report Reporter) error

	// Destroy stops and deletes the device and all its storage. Must succeed
	// (return nil) if the device does not exist.
	Destroy(ctx context.Context, deviceID string) error

	// List returns the status of every device this driver manages on this host
	// (used after agent restarts to rebuild state). Only devices created by
	// Tossbox must be returned (e.g. identified by name prefix or metadata).
	List(ctx context.Context) ([]*agentv1.DeviceStatus, error)

	// Status returns the current status of one device. Must return a status
	// with State DEVICE_STATE_DESTROYED (and nil error) if it does not exist.
	// InternalIp must be filled once the device has an address reachable from
	// the agent (used for port forwarding and readiness checks).
	Status(ctx context.Context, deviceID string) (*agentv1.DeviceStatus, error)
}

// PasswordSetter is implemented by drivers that can change the password of
// an existing device (reported as DriverCapabilities.password_reset).
type PasswordSetter interface {
	// SetPassword makes the password in spec's services the password of the
	// device's default user and of its remote access services (e.g. VNC).
	// The agent core calls it only while the device runs and is ready, never
	// concurrently with Ensure/Destroy of the same device. Must be idempotent.
	SetPassword(ctx context.Context, spec *agentv1.DeviceSpec) error
}

// Backup identifies one backup of a device. Dir is an existing directory
// owned by the agent core (<data_dir>/backups/<device>/<backup>/data) where
// the driver stores the backup; drivers that keep backups elsewhere (e.g.
// Incus snapshots) may leave it empty. The core deletes Dir itself.
type Backup struct {
	ID  string
	Dir string
}

// Backuper is implemented by drivers that can back up devices and restore
// them (reported as DriverCapabilities.backups). The core never calls these
// concurrently with each other or with Ensure/Destroy for the same device.
type Backuper interface {
	// BackupsSupported reports whether devices of this driver on this node
	// can be backed up right now (e.g. a backend that supports it is enabled).
	BackupsSupported() bool
	// CreateBackup captures the device's disks/state into b. The device may
	// be running: the driver pauses or freezes it while capturing so the
	// backup is consistent (like after a power cut) and resumes it after.
	// It returns the bytes stored outside b.Dir (0 if everything is in it).
	CreateBackup(ctx context.Context, spec *agentv1.DeviceSpec, b Backup, progress func(msg string)) (int64, error)
	// RestoreBackup powers the device off (forcefully) and replaces its
	// disks/state with the backup. The core then runs Ensure again, which
	// starts the device if its spec says so.
	RestoreBackup(ctx context.Context, spec *agentv1.DeviceSpec, b Backup, progress func(msg string)) error
	// DeleteBackup removes what the driver stored outside b.Dir. Must
	// succeed if the backup or the device no longer exists.
	DeleteBackup(ctx context.Context, deviceID string, b Backup) error
}

// ArtifactBackuper is implemented by drivers whose backups can leave the
// node as self-contained artifacts and come back, also into a device that
// doesn't exist yet (reported as DriverCapabilities.backup_artifacts; see
// tb-proto docs/PROTOCOL-v0.9.md sections 2-3). The core does the transfer,
// the tar packing/unpacking (with the protocol's extraction rules) and the
// compatibility checks; the driver only produces and consumes the data/
// tree. Calls are serialized with all other work on the same device.
type ArtifactBackuper interface {
	Backuper
	// BackupArtifactsSupported reports whether exports and artifact
	// restores work on this node right now.
	BackupArtifactsSupported() bool
	// ArtifactBackend is the backend a backup of a device with this spec
	// has (ArtifactInfo.backend, "" if the driver has no backends). Restores
	// are only accepted from artifacts with the same backend.
	ArtifactBackend(spec *agentv1.DeviceSpec) string
	// ExportBackup prepares the data/ tree of the artifact for the READY
	// backup b. It returns the directory whose content becomes data/:
	// b.Dir itself if the backup is already self-contained, or a directory
	// below staging (an empty directory owned by the core, deleted after the
	// upload) for content the driver keeps elsewhere or has to convert
	// (e.g. a disk overlay flattened onto its base image, an Incus export).
	// The tree may only contain regular files and directories and must be
	// enough to recreate the device on another node with the same driver,
	// backend and arch, together with the DeviceSpec: disks, UEFI NVRAM, TPM
	// state and the driver metadata needed to boot it.
	ExportBackup(ctx context.Context, spec *agentv1.DeviceSpec, b Backup, staging string, progress func(msg string)) (*BackupExport, error)
	// ImportBackup gives the device the disks/state of an extracted backup
	// artifact: dir is the artifact's data/ tree (verified and extracted by
	// the core; deleted by the core afterwards, the driver may move files
	// out of it), info its ArtifactInfo.
	//
	// Existing device: power it off (forcefully) and replace its
	// disks/state, as RestoreBackup does.
	//
	// Device that doesn't exist: create it from dir according to spec
	// WITHOUT fetching the template image and WITHOUT guest provisioning
	// (no cloud-init seed, no unattended install): resources (grow the disk
	// to resources.storage_gb if that is larger), network policy, GPU and
	// everything else outside the guest disk come from the spec, the device
	// gets new MAC/IP addresses. Leave it stopped. On error remove whatever
	// was created.
	//
	// Either way the core runs Ensure afterwards, which converges power.
	ImportBackup(ctx context.Context, spec *agentv1.DeviceSpec, dir string, info *agentv1.ArtifactInfo, progress func(msg string)) error
}

// BackupExport describes the data/ tree prepared by ExportBackup.
type BackupExport struct {
	// Dir becomes data/ in the artifact.
	Dir string
	// MinStorageGB is the virtual disk size of the backup in GiB (rounded
	// up): devices restored from it can't have less storage.
	MinStorageGB int64
	// Params are driver metadata needed to boot the content
	// (ArtifactInfo.params), e.g. libvirt "firmware", "tpm", "machine".
	Params map[string]string
}

// ImageCapture is one ImageCaptureSpec handed to ImageCapturer.CaptureImage.
type ImageCapture struct {
	ID string
	// Backup is the READY local backup to capture from; nil = the device's
	// current disks.
	Backup *Backup
	// Generalize: reset the copy's identity offline, best effort
	// (ImageCaptureSpec.generalize).
	Generalize bool
	// Staging is an empty directory owned by the core where the driver
	// puts the image. The core deletes it after the upload.
	Staging string
}

// CapturedImage is the result of ImageCapturer.CaptureImage.
type CapturedImage struct {
	// Path is the image below Staging: a file for "qcow2", "raw" and
	// "vhdx", a directory (packed as the artifact's data/) for "tar".
	Path   string
	Format string
	// MinStorageGB is the image's virtual disk size in GiB (rounded up).
	MinStorageGB int64
	// Generalized reports whether generalization was actually done.
	Generalized bool
	// Notes says what was done, shown in ImageCaptureStatus.message (e.g.
	// "generalized with virt-sysprep", "Windows: run sysprep in the guest").
	Notes string
	// Backend and Params go into ArtifactInfo (e.g. libvirt "firmware").
	Backend string
	Params  map[string]string
}

// ImageCapturer is implemented by drivers that can save device images as
// template artifacts (DriverCapabilities.image_capture). Drivers that
// report the capability must also boot templates whose ImageSpec url is
// "artifact:<id>": Images.Fetch downloads, verifies, decompresses and
// caches those (tar images come back as a directory).
type ImageCapturer interface {
	ImageCaptureSupported() bool
	// CaptureImage copies the source (c.Backup, or the device's current
	// disks: a running device is paused or frozen only while its disks are
	// copied, as for a backup), generalizes the copy if asked, and converts
	// it into the driver's image format below c.Staging. The device itself
	// is never modified.
	CaptureImage(ctx context.Context, spec *agentv1.DeviceSpec, c ImageCapture, progress func(msg string)) (*CapturedImage, error)
}

// ResizeRequest says which parts of spec.resources Resizer.Resize applies.
type ResizeRequest struct {
	// CPURAM: vcpus, ram_mb and cpu_cap_percent.
	CPURAM bool
	// Disk: grow the device disk to storage_gb (never shrink).
	Disk bool
	// Live: the device is running; apply without restarting it. The core
	// asks for live changes only if ResizeCapabilities has the *_live flag.
	Live bool
}

// Resizer is implemented by drivers that apply resource changes to
// existing devices (DriverCapabilities.resize). The core compares
// spec.resources with AppliedResources, decides what can be applied now
// (stopped device, or *_live capability), keeps the rest pending until the
// device is stopped, and reports applied_resources / resources_pending /
// resize_error. It never restarts a device to resize it.
type Resizer interface {
	ResizeCapabilities() *agentv1.ResizeCapabilities
	// AppliedResources returns what the device is configured with now
	// (storage_gb = virtual disk size, rounded down), nil if it doesn't
	// exist. Fields the driver can't tell are taken from the spec by the
	// core (return them as 0); gpus is not resized and may be 0.
	AppliedResources(ctx context.Context, deviceID string) (*agentv1.Resources, error)
	// Resize applies spec.resources as requested. A growing disk is the
	// virtual disk only: partitions and filesystems are grown by the guest
	// (cloud-init growpart at boot); drivers may do it best effort.
	Resize(ctx context.Context, spec *agentv1.DeviceSpec, req ResizeRequest) error
}

// PublicNetworkState is how far a device's guest side matches its
// DeviceSpec.public_network.
type PublicNetworkState struct {
	// RestartRequired: the public NIC or the guest's network configuration is
	// updated when the device is stopped and started.
	RestartRequired bool
	// ManualConfig: the user has to configure the addresses in the guest;
	// Message says why.
	ManualConfig bool
	Message      string
}

// PublicNetworker is implemented by drivers that can give devices a public
// NIC (DriverCapabilities.public_addresses): a second NIC whose host side is
// a TAP named pubnet.TapName(device id), present while the device runs. The
// core owns the node side (routes, firewall; internal/pubnet). In Ensure the
// driver creates the NIC and configures the guest with the addresses of
// spec.public_network; on existing devices before it starts them.
type PublicNetworker interface {
	PublicNetworkSupported() bool
	PublicNetworkState(ctx context.Context, spec *agentv1.DeviceSpec) (PublicNetworkState, error)
}

// Credentials returns the user and password of the spec's first service
// that has a password (the template's default user if no service names one).
func Credentials(spec *agentv1.DeviceSpec) (user, password string) {
	for _, s := range spec.GetServices() {
		if s.GetPassword() != "" {
			user, password = s.GetUsername(), s.GetPassword()
			break
		}
	}
	if user == "" {
		user = spec.GetTemplate().GetDefaultUser()
	}
	return user, password
}

// Reporter receives progress updates during Ensure. state is usually
// PROVISIONING; message is human readable ("Downloading image (42%)").
type Reporter func(state agentv1.DeviceState, message string)

// Images fetches and caches base images (implemented by internal/images).
type Images interface {
	// Fetch makes the image available locally and returns its path.
	// Supports https:// (download + cache + optional sha256), local:<file>
	// and artifact:<id> (Artifacts.Download with img.download_token,
	// sha256-verified, decompressed, cached by artifact id; "tar" images
	// are extracted and the returned path is a directory). A rejected
	// download token yields an error wrapping artifact.ErrTokenRejected.
	// docker:// and oci:// are not handled here (drivers pull them themselves).
	Fetch(ctx context.Context, img *agentv1.ImageSpec, progress func(done, total int64)) (string, error)
}

// Licenses resolves Windows license keys (implemented by internal/licenses).
type Licenses interface {
	// Resolve returns the product key for a device ("" for LICENSE_MODE_NONE).
	// For pool mode it leases a free key from the node config, bound to deviceID.
	Resolve(deviceID string, spec *agentv1.LicenseSpec) (string, error)
	// Release frees a leased pool key (no-op if none).
	Release(deviceID string)
}

// Env is what the agent core hands to a driver factory.
type Env struct {
	NodeName string
	// DataDir is a per-driver persistent directory (e.g. /var/lib/tb-agent/libvirt).
	DataDir  string
	Images   Images
	Licenses Licenses
	Log      *slog.Logger
	// ADBPublicKey is the agent's own adb key (adb_keys format). Drivers
	// that enable adb authentication install it next to the user's keys so
	// readiness checks can authenticate.
	ADBPublicKey string
	// GPU hands out the node's GPU (render node, SR-IOV VFs). May be nil.
	GPU GPU
}

// GPU is implemented by internal/gpu.
type GPU interface {
	// RenderNode is the shared DRM render node ("" if none).
	RenderNode() string
	// VFs lists the SR-IOV virtual functions available to devices.
	VFs() []string
	// Acquire leases a virtual function to the device (idempotent).
	Acquire(deviceID string) (string, error)
	// Release frees the device's virtual function.
	Release(deviceID string)
}

// Network policies (DeviceSpec.network_policy).
const (
	PolicyInternet = "internet"
	PolicyOffline  = "offline"
)

// NetworkPolicy returns the spec's network policy ("" means internet) or an
// error for unknown values.
func NetworkPolicy(spec *agentv1.DeviceSpec) (string, error) {
	switch p := spec.GetNetworkPolicy(); p {
	case "", PolicyInternet:
		return PolicyInternet, nil
	case PolicyOffline:
		return PolicyOffline, nil
	default:
		return "", fmt.Errorf("unknown network policy %q", p)
	}
}

// WantsGPU reports whether the device should get a GPU.
func WantsGPU(spec *agentv1.DeviceSpec) bool { return spec.GetResources().GetGpus() > 0 }

// Factory creates a driver from its YAML config section (may be nil/empty).
type Factory func(env Env, cfg *yaml.Node) (Driver, error)

var (
	mu        sync.Mutex
	factories = map[string]Factory{}
)

// Register makes a driver available under name. Called from driver packages' init().
func Register(name string, f Factory) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := factories[name]; dup {
		panic("driver: duplicate registration of " + name)
	}
	factories[name] = f
}

// New instantiates a registered driver.
func New(name string, env Env, cfg *yaml.Node) (Driver, error) {
	mu.Lock()
	f, ok := factories[name]
	mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("driver: unknown driver %q (available: %v)", name, Names())
	}
	return f(env, cfg)
}

// Names lists registered drivers.
func Names() []string {
	mu.Lock()
	defer mu.Unlock()
	out := make([]string, 0, len(factories))
	for n := range factories {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// DecodeConfig decodes a driver config section into v (no-op if cfg is nil).
func DecodeConfig(cfg *yaml.Node, v any) error {
	if cfg == nil || cfg.Kind == 0 {
		return nil
	}
	return cfg.Decode(v)
}

// DomainName returns the conventional backend object name for a device
// ("tb-" + device id). Drivers should use it so Tossbox resources are
// recognizable and never collide with unrelated VMs/containers on the host.
func DomainName(deviceID string) string { return "tb-" + deviceID }

// EndpointResolver is an optional driver extension for services that are not
// served at internal_ip:internal_port (e.g. libvirt's VNC console, which QEMU
// serves on the host, or per-service ports of a remote worker). handled=false
// means "use internal_ip:internal_port"; handled=true with endpoint "" means
// "not reachable right now". endpoint is "host:port" as seen from the agent.
type EndpointResolver interface {
	ServiceEndpoint(ctx context.Context, deviceID, service string) (endpoint string, handled bool)
}
