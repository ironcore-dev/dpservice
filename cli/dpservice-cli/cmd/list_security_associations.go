// SPDX-FileCopyrightText: SAP SE or an SAP affiliate company and IronCore contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/ironcore-dev/dpservice/cli/dpservice-cli/util"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func ListSecurityAssociations(dpdkClientFactory DPDKClientFactory, rendererFactory RendererFactory) *cobra.Command {
	var (
		opts ListSecurityAssociationsOptions
	)

	cmd := &cobra.Command{
		Use:     "securityassociations",
		Short:   "List all IPsec Security Associations, by identity only",
		Example: "dpservice-cli list securityassociations",
		Aliases: SecurityAssociationAliases,
		Args:    cobra.ExactArgs(0),
		RunE: func(cmd *cobra.Command, args []string) error {
			return RunListSecurityAssociations(
				cmd.Context(),
				dpdkClientFactory,
				rendererFactory,
				opts,
			)
		},
	}

	opts.AddFlags(cmd.Flags())

	util.Must(opts.MarkRequiredFlags(cmd))

	return cmd
}

type ListSecurityAssociationsOptions struct {
	SortBy string
}

func (o *ListSecurityAssociationsOptions) AddFlags(fs *pflag.FlagSet) {
	fs.StringVar(&o.SortBy, "sort-by", "", "Column to sort by.")
}

func (o *ListSecurityAssociationsOptions) MarkRequiredFlags(cmd *cobra.Command) error {
	return nil
}

func RunListSecurityAssociations(
	ctx context.Context,
	dpdkClientFactory DPDKClientFactory,
	rendererFactory RendererFactory,
	opts ListSecurityAssociationsOptions,
) error {
	client, cleanup, err := dpdkClientFactory.NewClient(ctx)
	if err != nil {
		return fmt.Errorf("error getting dpdk client: %w", err)
	}
	defer DpdkClose(cleanup)

	saList, err := client.ListSecurityAssociations(ctx)
	if err != nil {
		return fmt.Errorf("error listing security associations: %w", err)
	}

	// sort items in list
	sas := saList.Items
	sort.SliceStable(sas, func(i, j int) bool {
		mi, mj := sas[i], sas[j]
		switch strings.ToLower(opts.SortBy) {
		case "spi":
			return mi.Spi < mj.Spi
		case "direction":
			if mi.Direction != mj.Direction {
				return mi.Direction < mj.Direction
			}
			return mi.Spi < mj.Spi
		default:
			if mi.Vni != mj.Vni {
				return mi.Vni < mj.Vni
			}
			return mi.Spi < mj.Spi
		}
	})
	saList.Items = sas

	return rendererFactory.RenderList("", os.Stdout, saList)
}
