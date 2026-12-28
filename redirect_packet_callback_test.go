//go:build linux

package tun

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStartCustomRedirectPacketRelayRejectsMissingCallback(t *testing.T) {
	redirect := &autoRedirect{}
	var err error
	require.NotPanics(t, func() {
		err = redirect.startCustomRedirectPacketRelay()
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "custom redirect packet callback is not configured")
	require.Zero(t, redirect.redirectPacketPort)
	require.Nil(t, redirect.redirectPacketRelay)
}
