package libvirt

import "testing"

func TestVNCGraphics(t *testing.T) {
	dom := `<domain><devices>
    <graphics type='vnc' port='5901' autoport='yes' listen='127.0.0.1' passwd='oldpass1'>
      <listen type='address' address='127.0.0.1'/>
    </graphics>
    <graphics type='egl-headless'>
      <gl rendernode='/dev/dri/renderD128'/>
    </graphics>
  </devices></domain>`
	g, ok := vncGraphics(dom, "n&w<pass'word") // VNC uses 8 characters
	if !ok {
		t.Fatal("no vnc graphics found")
	}
	want := `<graphics passwd='n&amp;w&lt;pass' type='vnc' port='5901' autoport='yes' listen='127.0.0.1'>
      <listen type='address' address='127.0.0.1'/>
    </graphics>`
	if g != want {
		t.Fatalf("got\n%s\nwant\n%s", g, want)
	}
	if _, ok := vncGraphics(`<domain><devices><graphics type='spice'/></devices></domain>`, "x"); ok {
		t.Fatal("spice graphics matched")
	}
	g, _ = vncGraphics(`<graphics type="vnc" autoport="yes"/>`, "abc")
	if g != `<graphics passwd='abc' type="vnc" autoport="yes"/>` {
		t.Fatalf("self-closing: %s", g)
	}
}
