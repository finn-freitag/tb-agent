//go:build windows

package libvirt

// oNoFollow does not exist on Windows (the libvirt driver is not used there;
// it only has to build).
const oNoFollow = 0
