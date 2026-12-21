// SPDX-License-Identifier: GPL-3.0-or-later

package service

import "testing"

func TestClassifyPortExposure(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		{"127.0.0.1", "localhost"},
		{"127.0.0.53", "localhost"},
		{"::1", "localhost"},
		{"0.0.0.0", "all"},
		{"*", "all"},
		{"::", "all"},
		{"192.168.1.10", "internal"},
		{"0.0.0.0%eth0", "internal"},
		{"[::1]", "localhost"},
	}
	for _, tc := range cases {
		if got := ClassifyPortExposure(tc.addr); got != tc.want {
			t.Errorf("ClassifyPortExposure(%q) = %q, want %q", tc.addr, got, tc.want)
		}
	}
}

func TestParseDockerPortsMap(t *testing.T) {
	out := "grafana\t0.0.0.0:3000->3000/tcp, [::]:3000->3000/tcp\n" +
		"dns\t0.0.0.0:53->53/udp, 0.0.0.0:53->53/tcp\n"
	m := ParseDockerPortsMap(out)
	if m["tcp:3000"] != "grafana" {
		t.Errorf("expected tcp:3000 -> grafana, got %q", m["tcp:3000"])
	}
	if m["udp:53"] != "dns" || m["tcp:53"] != "dns" {
		t.Errorf("expected 53 tcp/udp -> dns, got %+v", m)
	}
}

func TestParseSSOutput(t *testing.T) {
	ssOut := `Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
udp   UNCONN 0      0      0.0.0.0%eth0:68    0.0.0.0:*    users:(("dhclient",pid=412,fd=6))
tcp   LISTEN 0      4096   127.0.0.1:445      0.0.0.0:*    users:(("smbd",pid=810,fd=31))
tcp   LISTEN 0      4096   0.0.0.0:3000       0.0.0.0:*    users:(("docker-proxy",pid=900,fd=4))
tcp   LISTEN 0      4096   0.0.0.0:3000       0.0.0.0:*    users:(("docker-proxy",pid=900,fd=4))
tcp   LISTEN 0      128    [::]:22            [::]:*       users:(("sshd",pid=501,fd=4))
`
	dockerMap := map[string]string{"tcp:3000": "grafana"}
	entries := ParseSSOutput(ssOut, dockerMap)
	if len(entries) != 4 {
		t.Fatalf("expected 4 deduplicated entries, got %d: %+v", len(entries), entries)
	}

	if entries[0].Port != 22 || entries[0].Exposure != "all" || entries[0].Process != "sshd" {
		t.Errorf("unexpected entry[0]: %+v", entries[0])
	}
	if entries[1].Port != 68 || entries[1].Protocol != "udp" || entries[1].Exposure != "internal" {
		t.Errorf("unexpected entry[1]: %+v", entries[1])
	}
	if entries[2].Port != 445 || entries[2].Exposure != "localhost" || entries[2].Process != "smbd" {
		t.Errorf("unexpected entry[2]: %+v", entries[2])
	}
	if entries[3].Port != 3000 || entries[3].Container != "grafana" {
		t.Errorf("unexpected entry[3]: %+v", entries[3])
	}
}
