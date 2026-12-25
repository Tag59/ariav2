package tools

import (
	"slices"
	"testing"

	"github.com/Tag59/aria/internal/sandbox"
)

// Les CPE et le complément de version de nmap doivent être conservés : la base CVE
// s'appuie dessus.
func TestPortScanParse_ConserveCPE(t *testing.T) {
	const x = `<nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2p1 Ubuntu 4ubuntu0.5" extrainfo="Ubuntu Linux; protocol 2.0"><cpe>cpe:/a:openbsd:openssh:8.2p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service></port>
</ports></host></nmaprun>`
	out, err := NewPortScan("", sandbox.NetworkPolicy{}).Parse(sandbox.Result{Stdout: []byte(x)})
	if err != nil {
		t.Fatal(err)
	}
	s := out.Hosts[0].Services[0]
	if !slices.Contains(s.CPEs, "cpe:/a:openbsd:openssh:8.2p1") || s.Extra != "Ubuntu Linux; protocol 2.0" {
		t.Fatalf("service = %+v", s)
	}
}
