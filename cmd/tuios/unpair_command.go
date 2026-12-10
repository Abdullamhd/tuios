package main

import (
	"github.com/spf13/cobra"

	"github.com/Gaurav-Gosain/tuios/internal/hostsetup"
	"github.com/Gaurav-Gosain/tuios/internal/session"
)

// ponytail: unpair is hosts remove under the name a phone owner looks for;
// hosts remove already drops the [hosts.DEVICE] table and the tuios-pair key.
func newUnpairCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "unpair DEVICE",
		Short: "Remove a paired device: its [hosts.DEVICE] table and its key",
		Long: `Remove a device that tuios pair added, or any machine in the [hosts] table.

It removes the [hosts.DEVICE] table from config.toml and every line that
tuios added for DEVICE to ~/.ssh/authorized_keys (tuios-pair:DEVICE and
tuios-host=DEVICE). A link the device has open closes at once. It is the same
as 'tuios hosts remove DEVICE'.

It runs only on this machine. No linked machine can unpair a device here.`,
		Example:           `  tuios unpair phone`,
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeConfiguredHosts,
		RunE:              func(_ *cobra.Command, args []string) error { return runHostRemove(args[0]) },
	}
}

func init() {
	session.RemoveOwnKeys = func(name string) (int, error) {
		return hostsetup.RemoveAuthorizedKeys(hostsetup.AuthorizedKeysPath(), name)
	}
}
