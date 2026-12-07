package fingerprint

import (
	"testing"
)

func TestBanners(t *testing.T) {
	for _, c := range []struct {
		data                  string
		probe                 string
		service, product, ver string
		auth                  string
	}{
		{"SSH-2.0-OpenSSH_7.4\r\n", "", "ssh", "OpenSSH", "7.4", ""},
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", "", "ssh", "OpenSSH", "9.6p1", ""},
		{"SSH-2.0-dropbear_2022.83\r\n", "", "ssh", "dropbear", "2022.83", ""},
		{"220 (vsFTPd 3.0.3)\r\n", "", "ftp", "vsFTPd", "3.0.3", ""},
		{"220 mail.example.org ESMTP Postfix\r\n", "", "smtp", "Postfix", "", ""},
		{"+OK Dovecot ready.\r\n", "", "pop3", "Dovecot", "", ""},
		{"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", "", "imap", "Dovecot", "", ""},
		{"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nContent-Length: 0\r\n\r\n", "http", "http", "nginx", "1.18.0", ""},
		{"HTTP/1.0 404 Not Found\r\nServer: Apache\r\n\r\n", "http", "http", "Apache", "", ""},
		{"+PONG\r\n", "redis", "redis", "Redis", "", "none"},
		{"-NOAUTH Authentication required.\r\n", "redis", "redis", "Redis", "", "required"},
		{"VERSION 1.6.21\r\n", "memcached", "memcached", "memcached", "1.6.21", "none"},
		{"RFB 003.008\n", "", "vnc", "VNC", "003.008", ""},
		{"\r\nUbuntu 22.04 LTS\r\nweb-01 login: ", "", "telnet", "", "", ""},
	} {
		m := Identify([]byte(c.data), c.probe)
		if m.Service != c.service || m.Product != c.product || m.Version != c.ver || m.Auth != c.auth {
			t.Errorf("%q: got %+v", c.data, m)
		}
	}
}

func TestBinaryGreetings(t *testing.T) {
	telnet := []byte{0xff, 0xfd, 0x18, 0xff, 0xfd, 0x20}
	if m := Identify(telnet, ""); m.Service != "telnet" {
		t.Fatalf("telnet: %+v", m)
	}
	ver := "5.7.33-log"
	my := append([]byte{byte(len(ver) + 2), 0, 0, 0, 0x0a}, ver...)
	my = append(my, 0, 1, 2, 3)
	if m := Identify(my, ""); m.Service != "mysql" || m.Product != "MySQL" || m.Version != "5.7.33" {
		t.Fatalf("mysql: %+v", m)
	}
	ma := append([]byte{20, 0, 0, 0, 0x0a}, "10.11.6-MariaDB"...)
	ma = append(ma, 0)
	if m := Identify(ma, ""); m.Product != "MariaDB" || m.Version != "10.11.6" {
		t.Fatalf("mariadb: %+v", m)
	}
}

func TestUnknown(t *testing.T) {
	if m := Identify(nil, ""); m.Service != "unknown" || m.Known() {
		t.Fatal("empty")
	}
	if m := Identify([]byte("hello there\n"), ""); m.Info != "text banner" {
		t.Fatalf("%+v", m)
	}
	if m := Identify([]byte{1, 2, 3, 4, 5, 6, 7, 8}, ""); m.Service != "unknown" || m.Info != "" {
		t.Fatalf("%+v", m)
	}
}

func TestLabel(t *testing.T) {
	if (Match{Service: "ssh", Product: "OpenSSH", Version: "7.4"}).Label() != "OpenSSH 7.4" {
		t.Fatal("full label")
	}
	if (Match{Service: "telnet"}).Label() != "telnet" {
		t.Fatal("service label")
	}
}

func TestClean(t *testing.T) {
	if got := Clean([]byte("SSH-2.0\r\n\xff\x01"), 64); got != `SSH-2.0\r\n\xff\x01` {
		t.Fatalf("%q", got)
	}
	if got := Clean([]byte("abcdef"), 3); got != "abc" {
		t.Fatalf("%q", got)
	}
}

func TestVersionLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"7.4", "8.0", true}, {"9.6p1", "8.0", false}, {"8.0", "8.0", false}, {"1.18.0", "1.18.1", true}, {"1.6", "1.6.0", false},
	} {
		if got := VersionLess(c.a, c.b); got != c.want {
			t.Errorf("VersionLess(%s, %s) = %v", c.a, c.b, got)
		}
	}
}
