package proxy

import "testing"

func TestPreferredIP(t *testing.T) {
	cases := []struct {
		host string
		want string
		ok   bool
	}{
		{"api.nrd.nie.163.com", preferredAPIIP, true},
		{"API.NRD.NIE.163.COM.", preferredAPIIP, true},
		{"api-ipv4.nrd.nie.163.com", preferredAPIIP, true},
		{"sig-3303-d.nrd.nie.163.com", preferredSigIP, true},
		{"sig-9999-a.nrd.nie.163.com", preferredSigIP, true},
		{"api-dcdn.nrd.nie.163.com", "", false},
		{"api-event.nrd.nie.163.com", "", false},
		{"relay-mg-3303-d.nrd.nie.163.com", "", false},
		{"example.com", "", false},
		{"sig.example.com", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, ok := preferredIP(tc.host)
		if got != tc.want || ok != tc.ok {
			t.Errorf("preferredIP(%q) = (%q, %v)，期望 (%q, %v)", tc.host, got, ok, tc.want, tc.ok)
		}
	}
}
