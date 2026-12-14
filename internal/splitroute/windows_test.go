//go:build windows

package splitroute

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestWindowsDNSConfiguratorOverridesIPv6RDNSS(t *testing.T) {
	ctx := context.Background()
	var cmds []string
	failIPv6 := false

	dns := &windowsDNSConfigurator{
		runCmd: func(_ context.Context, name string, args ...string) (string, error) {
			cmd := name + " " + strings.Join(args, " ")
			cmds = append(cmds, cmd)
			if failIPv6 && strings.Contains(cmd, "interface ipv6") {
				return "", errors.New("ipv6 disabled")
			}
			return "", nil
		},
	}

	snap := NetworkSnapshot{
		OrigIfaceName:  "Ethernet",
		OrigIfaceIndex: 13,
		TUNIfaceName:   TUNIfaceName,
		DNSStrategy:    dnsStrategyWindowsNetsh,
		WinAdapterDNSBackups: []WinAdapterDNSBackup{
			{IfaceIndex: 13, IfaceName: "Ethernet"},
			{IfaceIndex: 27, IfaceName: "vEthernet (Default Switch)", IPv4DNS: []string{"1.1.1.1"}, IPv6DNS: []string{"2606:4700:4700::1111"}},
		},
	}

	if err := dns.ApplyTUNDNS(ctx, snap, netip.MustParseAddr(TUNDNSServer)); err != nil {
		t.Fatalf("ApplyTUNDNS failed: %v", err)
	}

	for _, cmd := range cmds {
		if strings.Contains(cmd, "ipv6 delete dnsservers") {
			t.Fatalf("ApplyTUNDNS must override IPv6 DNS statically rather than deleting (RDNSS leak), saw: %q", cmd)
		}
	}

	wantEthV4 := "netsh interface ipv4 set dnsservers name=Ethernet source=static address=198.18.0.2 register=none validate=no"
	wantEthV6 := "netsh interface ipv6 set dnsservers name=Ethernet source=static address=fd98:18::2 register=none validate=no"
	wantVethV4 := "netsh interface ipv4 set dnsservers name=vEthernet (Default Switch) source=static address=198.18.0.2 register=none validate=no"
	wantVethV6 := "netsh interface ipv6 set dnsservers name=vEthernet (Default Switch) source=static address=fd98:18::2 register=none validate=no"
	for _, want := range []string{wantEthV4, wantEthV6, wantVethV4, wantVethV6} {
		if !slices.Contains(cmds, want) {
			t.Fatalf("missing expected ApplyTUNDNS command %q in %v", want, cmds)
		}
	}

	// IPv6-disabled hosts must still succeed even if ipv6 netsh fails.
	cmds = nil
	failIPv6 = true
	if err := dns.ApplyTUNDNS(ctx, snap, netip.MustParseAddr(TUNDNSServer)); err != nil {
		t.Fatalf("ApplyTUNDNS must ignore IPv6 netsh failure, got: %v", err)
	}

	// RestoreDNS must restore DHCP on DHCP adapters and static entries on static adapters.
	cmds = nil
	failIPv6 = false
	if err := dns.RestoreDNS(ctx, snap); err != nil {
		t.Fatalf("RestoreDNS failed: %v", err)
	}
	wantRestore := []string{
		"netsh interface ipv4 set dnsservers name=Ethernet source=dhcp",
		"netsh interface ipv6 set dnsservers name=Ethernet source=dhcp",
		"netsh interface ipv4 set dnsservers name=vEthernet (Default Switch) source=static address=1.1.1.1 register=none validate=no",
		"netsh interface ipv6 set dnsservers name=vEthernet (Default Switch) source=static address=2606:4700:4700::1111 register=none validate=no",
	}
	for _, want := range wantRestore {
		if !slices.Contains(cmds, want) {
			t.Fatalf("missing expected RestoreDNS command %q in %v", want, cmds)
		}
	}
}
