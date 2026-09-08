// SPDX-FileCopyrightText: SAP SE or an SAP affiliate company and IronCore contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"github.com/ironcore-dev/dpservice/cli/dpservice-cli/util"
	"github.com/spf13/cobra"
)

func Command() *cobra.Command {
	cobra.EnableCaseInsensitive = true

	dpdkClientOptions := &DPDKClientOptions{}
	rendererOptions := &RendererOptions{}

	cmd := &cobra.Command{
		Use:           "dpservice-cli [command]",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE:          SubcommandRequired,
		Version:       util.BuildVersion,
	}

	rendererOptions.AddFlags(cmd.PersistentFlags())
	dpdkClientOptions.AddFlags(cmd.PersistentFlags())

	cmd.AddCommand(
		Create(dpdkClientOptions),
		Get(dpdkClientOptions),
		List(dpdkClientOptions),
		Delete(dpdkClientOptions),
		Set(dpdkClientOptions),
		Update(dpdkClientOptions),
		Reset(dpdkClientOptions),
		Init(dpdkClientOptions, rendererOptions),
		Capture(dpdkClientOptions),
		Encryption(dpdkClientOptions),
		completionCmd,
	)

	return cmd
}
