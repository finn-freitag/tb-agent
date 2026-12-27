package cloudinit

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestNetworkConfigPublic(t *testing.T) {
	b := NetworkConfig("52:54:00:00:00:01", &PublicNIC{MAC: "52:54:00:00:00:02",
		Addresses: []string{"2001:db8::1/64", "203.0.113.5/24", "203.0.113.6/24"}, Gateway4: "203.0.113.1", Gateway6: "fe80::1"})
	var c struct {
		Version int
		Config  []struct {
			Name    string
			MAC     string `yaml:"mac_address"`
			Subnets []struct {
				Type, Address string
				Routes        []struct {
					Network, Gateway string
					Prefix, Metric   int
				}
			}
		}
	}
	if err := yaml.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if c.Version != 1 || len(c.Config) != 2 || c.Config[0].MAC != "52:54:00:00:00:01" || c.Config[0].Subnets[0].Type != "dhcp4" {
		t.Fatalf("%s", b)
	}
	s := c.Config[1].Subnets
	if len(s) != 3 || s[0].Address != "203.0.113.5/24" || s[0].Routes[0].Gateway != "203.0.113.1" || s[0].Routes[0].Metric != 50 ||
		len(s[1].Routes) != 0 || s[2].Type != "static6" || s[2].Routes[0].Network != "::" || s[2].Routes[0].Gateway != "fe80::1" {
		t.Fatalf("%s", b)
	}
	if b := NetworkConfig("52:54:00:00:00:01", nil); strings.Contains(string(b), "eth1") {
		t.Fatalf("%s", b)
	}
}

func TestNetworkUpdatesOnlyWhenAsked(t *testing.T) {
	for _, on := range []bool{false, true} {
		s, err := Linux(Params{InstanceID: "i", User: "u", Password: "p", NetworkUpdates: on})
		if err != nil || strings.Contains(string(s.UserData), "boot-new-instance") != on {
			t.Fatalf("%v: %v\n%s", on, err, s.UserData)
		}
	}
}
