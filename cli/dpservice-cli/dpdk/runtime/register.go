// SPDX-FileCopyrightText: Contributors to the IronCore project
// SPDX-License-Identifier: Apache-2.0

package runtime

import "github.com/ironcore-dev/dpservice/go/dpservice-go/api"

var DefaultScheme = NewScheme()

func init() {
	if err := DefaultScheme.Add(
		&api.Interface{},
		&api.InterfaceList{},
		&api.Prefix{},
		&api.PrefixList{},
		&api.Route{},
		&api.RouteList{},
		&api.VirtualIP{},
		&api.LoadBalancer{},
		&api.LoadBalancerList{},
		&api.LoadBalancerTarget{},
		&api.LoadBalancerPrefix{},
		&api.LoadBalancerTargetList{},
		&api.Nat{},
		&api.NatList{},
		&api.NeighborNat{},
		&api.FirewallRule{},
		&api.Vni{},
	); err != nil {
		panic(err)
	}
}
