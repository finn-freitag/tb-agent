package libvirt

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	golibvirt "github.com/digitalocean/go-libvirt"
	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

var _ driver.PasswordSetter = (*Driver)(nil)

// SetPassword implements driver.PasswordSetter: the VNC password is changed
// on the running domain (and in its persistent config), the guest user's
// password through the QEMU guest agent (Linux qemu-guest-agent, Windows
// virtio-win guest tools).
func (d *Driver) SetPassword(ctx context.Context, spec *agentv1.DeviceSpec) error {
	user, password := driver.Credentials(spec)
	if tu := spec.GetTemplate().GetDefaultUser(); tu != "" {
		user = tu // the user created at provisioning (see create)
	}
	if password == "" {
		return errors.New("libvirt: the device spec has no password")
	}
	lv, err := d.conn()
	if err != nil {
		return err
	}
	dom, err := lv.DomainLookupByName(driver.DomainName(spec.DeviceId))
	if err != nil {
		return fmt.Errorf("libvirt: lookup: %w", err)
	}
	if err := setVNCPassword(lv, dom, password); err != nil {
		return err
	}
	if spec.GetTemplate().GetGuestProfile() == "none" || user == "" {
		return nil // unprovisioned guest (e.g. ChromeOS): no user to change
	}
	if err := lv.DomainSetUserPassword(dom, golibvirt.OptString{user}, golibvirt.OptString{password}, 0); err != nil {
		return fmt.Errorf("libvirt: set password of %s through the guest agent: %w", user, err)
	}
	return nil
}

func setVNCPassword(lv *golibvirt.Libvirt, dom golibvirt.Domain, password string) error {
	xml, err := lv.DomainGetXMLDesc(dom, golibvirt.DomainXMLSecure)
	if err != nil {
		return fmt.Errorf("libvirt: domain xml: %w", err)
	}
	g, ok := vncGraphics(xml, password)
	if !ok {
		return nil // no VNC display
	}
	flags := golibvirt.DomainDeviceModifyConfig
	if st, _, err := lv.DomainGetState(dom, 0); err == nil && golibvirt.DomainState(st) != golibvirt.DomainShutoff {
		flags |= golibvirt.DomainDeviceModifyLive
	}
	if err := lv.DomainUpdateDeviceFlags(dom, g, flags); err != nil {
		return fmt.Errorf("libvirt: set VNC password: %w", err)
	}
	return nil
}

var (
	vncGraphicsRE = regexp.MustCompile(`(?s)<graphics\s[^>]*type=['"]vnc['"][^>]*?(?:/>|>.*?</graphics>)`)
	passwdAttrRE  = regexp.MustCompile(`\s+passwd=(?:'[^']*'|"[^"]*")`)
)

// vncGraphics returns the domain's VNC <graphics> element with passwd set
// to the new password (VNC auth uses only 8 characters, as in create).
func vncGraphics(domainXML, password string) (string, bool) {
	g := vncGraphicsRE.FindString(domainXML)
	if g == "" {
		return "", false
	}
	if len(password) > 8 {
		password = password[:8]
	}
	g = passwdAttrRE.ReplaceAllString(g, "")
	g = strings.Replace(g, "<graphics ", "<graphics passwd='"+xmlEscape(password)+"' ", 1)
	return g, true
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "'", "&apos;", `"`, "&quot;").Replace(s)
}
