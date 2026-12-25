//go:build !windows

package tun

import "net/netip"

type processMatcher struct{}

func newProcessMatcher(_ []string) *processMatcher {
	return nil
}

func (m *processMatcher) MatchFlow(_ string, _, _ netip.AddrPort) (bool, string) {
	return false, ""
}
