// SPDX-FileCopyrightText: SAP SE or an SAP affiliate company and IronCore contributors
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/ironcore-dev/dpservice/go/dpservice-go/api"
	"github.com/ironcore-dev/dpservice/go/dpservice-go/errors"
	dpdkproto "github.com/ironcore-dev/dpservice/go/dpservice-go/proto"
)

type Client interface {
	GetLoadBalancer(ctx context.Context, id string, ignoredErrors ...[]uint32) (*api.LoadBalancer, error)
	ListLoadBalancers(ctx context.Context, ignoredErrors ...[]uint32) (*api.LoadBalancerList, error)
	CreateLoadBalancer(ctx context.Context, lb *api.LoadBalancer, ignoredErrors ...[]uint32) (*api.LoadBalancer, error)
	DeleteLoadBalancer(ctx context.Context, id string, ignoredErrors ...[]uint32) (*api.LoadBalancer, error)

	ListLoadBalancerPrefixes(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.PrefixList, error)
	CreateLoadBalancerPrefix(ctx context.Context, prefix *api.LoadBalancerPrefix, ignoredErrors ...[]uint32) (*api.LoadBalancerPrefix, error)
	DeleteLoadBalancerPrefix(ctx context.Context, interfaceID string, prefix *netip.Prefix, ignoredErrors ...[]uint32) (*api.LoadBalancerPrefix, error)

	ListLoadBalancerTargets(ctx context.Context, loadbalancerID string, ignoredErrors ...[]uint32) (*api.LoadBalancerTargetList, error)
	CreateLoadBalancerTarget(ctx context.Context, lbtarget *api.LoadBalancerTarget, ignoredErrors ...[]uint32) (*api.LoadBalancerTarget, error)
	DeleteLoadBalancerTarget(ctx context.Context, id string, targetIP *netip.Addr, ignoredErrors ...[]uint32) (*api.LoadBalancerTarget, error)

	GetInterface(ctx context.Context, id string, ignoredErrors ...[]uint32) (*api.Interface, error)
	ListInterfaces(ctx context.Context, ignoredErrors ...[]uint32) (*api.InterfaceList, error)
	CreateInterface(ctx context.Context, iface *api.Interface, ignoredErrors ...[]uint32) (*api.Interface, error)
	DeleteInterface(ctx context.Context, id string, ignoredErrors ...[]uint32) (*api.Interface, error)

	GetVirtualIP(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.VirtualIP, error)
	CreateVirtualIP(ctx context.Context, virtualIP *api.VirtualIP, ignoredErrors ...[]uint32) (*api.VirtualIP, error)
	DeleteVirtualIP(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.VirtualIP, error)

	ListPrefixes(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.PrefixList, error)
	CreatePrefix(ctx context.Context, prefix *api.Prefix, ignoredErrors ...[]uint32) (*api.Prefix, error)
	DeletePrefix(ctx context.Context, interfaceID string, prefix *netip.Prefix, ignoredErrors ...[]uint32) (*api.Prefix, error)

	ListRoutes(ctx context.Context, vni uint32, ignoredErrors ...[]uint32) (*api.RouteList, error)
	CreateRoute(ctx context.Context, route *api.Route, ignoredErrors ...[]uint32) (*api.Route, error)
	DeleteRoute(ctx context.Context, vni uint32, prefix *netip.Prefix, ignoredErrors ...[]uint32) (*api.Route, error)

	CreateSecurityAssociation(ctx context.Context, sa *api.SecurityAssociation, ignoredErrors ...[]uint32) (*api.SecurityAssociation, error)
	DeleteSecurityAssociation(ctx context.Context, id *api.SecurityAssociationMeta, ignoredErrors ...[]uint32) (*api.SecurityAssociation, error)
	UpdateSecurityAssociation(ctx context.Context, id *api.SecurityAssociationMeta, sa *api.SecurityAssociationUpdate, ignoredErrors ...[]uint32) (*api.SecurityAssociation, error)
	GetSecurityAssociation(ctx context.Context, id *api.SecurityAssociationMeta, ignoredErrors ...[]uint32) (*api.SecurityAssociation, error)
	ListSecurityAssociations(ctx context.Context, ignoredErrors ...[]uint32) (*api.SecurityAssociationList, error)
	GetNat(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.Nat, error)
	CreateNat(ctx context.Context, nat *api.Nat, ignoredErrors ...[]uint32) (*api.Nat, error)
	DeleteNat(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.Nat, error)
	ListLocalNats(ctx context.Context, natIP *netip.Addr, ignoredErrors ...[]uint32) (*api.NatList, error)

	CreateNeighborNat(ctx context.Context, nat *api.NeighborNat, ignoredErrors ...[]uint32) (*api.NeighborNat, error)
	ListNats(ctx context.Context, natIP *netip.Addr, natType string, ignoredErrors ...[]uint32) (*api.NatList, error)
	DeleteNeighborNat(ctx context.Context, neigbhorNat *api.NeighborNat, ignoredErrors ...[]uint32) (*api.NeighborNat, error)
	ListNeighborNats(ctx context.Context, natIP *netip.Addr, ignoredErrors ...[]uint32) (*api.NatList, error)

	ListFirewallRules(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.FirewallRuleList, error)
	CreateFirewallRule(ctx context.Context, fwRule *api.FirewallRule, ignoredErrors ...[]uint32) (*api.FirewallRule, error)
	GetFirewallRule(ctx context.Context, interfaceID string, ruleID string, ignoredErrors ...[]uint32) (*api.FirewallRule, error)
	DeleteFirewallRule(ctx context.Context, interfaceID string, ruleID string, ignoredErrors ...[]uint32) (*api.FirewallRule, error)

	GetFirewallParams(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.FirewallParams, error)
	SetFirewallParams(ctx context.Context, fwParams *api.FirewallParams, ignoredErrors ...[]uint32) (*api.FirewallParams, error)

	CheckInitialized(ctx context.Context, ignoredErrors ...[]uint32) (*api.Initialized, error)
	Initialize(ctx context.Context, ignoredErrors ...[]uint32) (*api.Initialized, error)
	GetVni(ctx context.Context, vni uint32, vniType uint8, ignoredErrors ...[]uint32) (*api.Vni, error)
	ResetVni(ctx context.Context, vni uint32, vniType uint8, ignoredErrors ...[]uint32) (*api.Vni, error)
	GetVersion(ctx context.Context, version *api.Version, ignoredErrors ...[]uint32) (*api.Version, error)

	EnableInterfaceEncryption(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.InterfaceEncryption, error)
	DisableInterfaceEncryption(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.InterfaceEncryption, error)
	GetInterfaceEncryption(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.InterfaceEncryption, error)

	CaptureStart(ctx context.Context, capture *api.CaptureStart, ignoredErrors ...[]uint32) (*api.CaptureStart, error)
	CaptureStop(ctx context.Context, ignoredErrors ...[]uint32) (*api.CaptureStop, error)
	CaptureStatus(ctx context.Context, ignoredErrors ...[]uint32) (*api.CaptureStatus, error)
}

type client struct {
	dpdkproto.DPDKironcoreClient
}

func NewClient(protoClient dpdkproto.DPDKironcoreClient) Client {
	return &client{protoClient}
}

func (c *client) GetLoadBalancer(ctx context.Context, id string, ignoredErrors ...[]uint32) (*api.LoadBalancer, error) {
	res, err := c.DPDKironcoreClient.GetLoadBalancer(ctx, &dpdkproto.GetLoadBalancerRequest{
		LoadbalancerId: []byte(id),
	})
	if err != nil {
		return &api.LoadBalancer{}, err
	}
	retLoadBalancer := &api.LoadBalancer{
		TypeMeta:         api.TypeMeta{Kind: api.LoadBalancerKind},
		LoadBalancerMeta: api.LoadBalancerMeta{ID: id},
		Status:           api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retLoadBalancer, errors.GetError(res.Status, ignoredErrors)
	}
	return api.ProtoLoadBalancerRequestToLoadBalancer(res, id)
}

func (c *client) ListLoadBalancers(ctx context.Context, ignoredErrors ...[]uint32) (*api.LoadBalancerList, error) {
	res, err := c.DPDKironcoreClient.ListLoadBalancers(ctx, &dpdkproto.ListLoadBalancersRequest{})
	if err != nil {
		return &api.LoadBalancerList{}, err
	}
	if res.GetStatus().GetCode() != 0 {
		return &api.LoadBalancerList{
			TypeMeta: api.TypeMeta{Kind: api.LoadBalancerListKind},
			Status:   api.ProtoStatusToStatus(res.Status)}, errors.GetError(res.Status, ignoredErrors)
	}

	lbs := make([]api.LoadBalancer, len(res.GetLoadbalancers()))
	for i, dpdkLb := range res.GetLoadbalancers() {
		lb, err := api.ProtoLoadBalancerToLoadBalancer(dpdkLb)
		if err != nil {
			return &api.LoadBalancerList{}, err
		}

		lbs[i] = *lb
	}

	return &api.LoadBalancerList{
		TypeMeta: api.TypeMeta{Kind: api.LoadBalancerListKind},
		Items:    lbs,
		Status:   api.ProtoStatusToStatus(res.Status),
	}, nil
}

func (c *client) CreateLoadBalancer(ctx context.Context, lb *api.LoadBalancer, ignoredErrors ...[]uint32) (*api.LoadBalancer, error) {
	if lb == nil {
		return &api.LoadBalancer{}, fmt.Errorf("error: input loadbalancer cannot be nil")
	}
	var lbPorts = make([]*dpdkproto.LbPort, 0, len(lb.Spec.Lbports))
	for _, p := range lb.Spec.Lbports {
		lbPort := &dpdkproto.LbPort{Port: p.Port, Protocol: dpdkproto.Protocol(p.Protocol)}
		lbPorts = append(lbPorts, lbPort)
	}
	res, err := c.DPDKironcoreClient.CreateLoadBalancer(ctx, &dpdkproto.CreateLoadBalancerRequest{
		LoadbalancerId:         []byte(lb.LoadBalancerMeta.ID),
		Vni:                    lb.Spec.VNI,
		LoadbalancedIp:         api.NetIPAddrToProtoIpAddress(lb.Spec.LbVipIP),
		LoadbalancedPorts:      lbPorts,
		PreferredUnderlayRoute: api.NetIPAddrToByteSlice(lb.Spec.UnderlayRoute),
	})
	if err != nil {
		return &api.LoadBalancer{}, err
	}
	retLoadBalancer := &api.LoadBalancer{
		TypeMeta:         api.TypeMeta{Kind: api.LoadBalancerKind},
		LoadBalancerMeta: lb.LoadBalancerMeta,
		Status:           api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retLoadBalancer, errors.GetError(res.Status, ignoredErrors)
	}

	underlayRoute, err := netip.ParseAddr(string(res.GetUnderlayRoute()))
	if err != nil {
		return retLoadBalancer, fmt.Errorf("error parsing underlay route: %w", err)
	}
	retLoadBalancer.Spec = lb.Spec
	retLoadBalancer.Spec.UnderlayRoute = &underlayRoute

	return retLoadBalancer, nil
}

func (c *client) DeleteLoadBalancer(ctx context.Context, id string, ignoredErrors ...[]uint32) (*api.LoadBalancer, error) {
	res, err := c.DPDKironcoreClient.DeleteLoadBalancer(ctx, &dpdkproto.DeleteLoadBalancerRequest{
		LoadbalancerId: []byte(id),
	})
	if err != nil {
		return &api.LoadBalancer{}, err
	}
	retLoadBalancer := &api.LoadBalancer{
		TypeMeta:         api.TypeMeta{Kind: api.LoadBalancerKind},
		LoadBalancerMeta: api.LoadBalancerMeta{ID: id},
		Status:           api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retLoadBalancer, errors.GetError(res.Status, ignoredErrors)
	}
	return retLoadBalancer, nil
}

func (c *client) ListLoadBalancerPrefixes(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.PrefixList, error) {
	res, err := c.DPDKironcoreClient.ListLoadBalancerPrefixes(ctx, &dpdkproto.ListLoadBalancerPrefixesRequest{
		InterfaceId: []byte(interfaceID),
	})
	if err != nil {
		return &api.PrefixList{}, err
	}
	if res.GetStatus().GetCode() != 0 {
		return &api.PrefixList{
			TypeMeta: api.TypeMeta{Kind: api.PrefixListKind},
			Status:   api.ProtoStatusToStatus(res.Status)}, errors.GetError(res.Status, ignoredErrors)
	}

	prefixes := make([]api.Prefix, len(res.GetPrefixes()))
	for i, dpdkPrefix := range res.GetPrefixes() {
		prefix, err := api.ProtoPrefixToPrefix(interfaceID, dpdkPrefix)
		if err != nil {
			return &api.PrefixList{}, err
		}
		prefix.Kind = api.LoadBalancerPrefixKind

		prefixes[i] = *prefix
	}

	return &api.PrefixList{
		TypeMeta:       api.TypeMeta{Kind: "LoadBalancerPrefixList"},
		PrefixListMeta: api.PrefixListMeta{InterfaceID: interfaceID},
		Items:          prefixes,
		Status:         api.ProtoStatusToStatus(res.Status),
	}, nil
}

func (c *client) CreateLoadBalancerPrefix(ctx context.Context, lbprefix *api.LoadBalancerPrefix, ignoredErrors ...[]uint32) (*api.LoadBalancerPrefix, error) {
	if lbprefix == nil {
		return &api.LoadBalancerPrefix{}, fmt.Errorf("error: input loadbalancer prefix cannot be nil")
	}
	lbPrefixAddr := lbprefix.Spec.Prefix.Addr()
	res, err := c.DPDKironcoreClient.CreateLoadBalancerPrefix(ctx, &dpdkproto.CreateLoadBalancerPrefixRequest{
		InterfaceId: []byte(lbprefix.InterfaceID),
		Prefix: &dpdkproto.Prefix{
			Ip:     api.NetIPAddrToProtoIpAddress(&lbPrefixAddr),
			Length: uint32(lbprefix.Spec.Prefix.Bits()),
		},
		PreferredUnderlayRoute: api.NetIPAddrToByteSlice(lbprefix.Spec.UnderlayRoute),
	})
	if err != nil {
		return &api.LoadBalancerPrefix{}, err
	}
	retLBPrefix := &api.LoadBalancerPrefix{
		TypeMeta:               api.TypeMeta{Kind: api.LoadBalancerPrefixKind},
		LoadBalancerPrefixMeta: lbprefix.LoadBalancerPrefixMeta,
		Spec: api.LoadBalancerPrefixSpec{
			Prefix: lbprefix.Spec.Prefix,
		},
		Status: api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retLBPrefix, errors.GetError(res.Status, ignoredErrors)
	}
	underlayRoute, err := netip.ParseAddr(string(res.GetUnderlayRoute()))
	if err != nil {
		return retLBPrefix, fmt.Errorf("error parsing underlay route: %w", err)
	}
	retLBPrefix.Spec.UnderlayRoute = &underlayRoute
	return retLBPrefix, nil
}

func (c *client) DeleteLoadBalancerPrefix(ctx context.Context, interfaceID string, prefix *netip.Prefix, ignoredErrors ...[]uint32) (*api.LoadBalancerPrefix, error) {
	if prefix == nil {
		return &api.LoadBalancerPrefix{}, fmt.Errorf("error: input prefix cannot be nil")
	}
	lbPrefixAddr := prefix.Addr()
	res, err := c.DPDKironcoreClient.DeleteLoadBalancerPrefix(ctx, &dpdkproto.DeleteLoadBalancerPrefixRequest{
		InterfaceId: []byte(interfaceID),
		Prefix: &dpdkproto.Prefix{
			Ip:     api.NetIPAddrToProtoIpAddress(&lbPrefixAddr),
			Length: uint32(prefix.Bits()),
		},
	})
	if err != nil {
		return &api.LoadBalancerPrefix{}, err
	}
	retLBPrefix := &api.LoadBalancerPrefix{
		TypeMeta:               api.TypeMeta{Kind: api.LoadBalancerPrefixKind},
		LoadBalancerPrefixMeta: api.LoadBalancerPrefixMeta{InterfaceID: interfaceID},
		Spec:                   api.LoadBalancerPrefixSpec{Prefix: *prefix},
		Status:                 api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retLBPrefix, errors.GetError(res.Status, ignoredErrors)
	}
	return retLBPrefix, nil
}

func (c *client) ListLoadBalancerTargets(ctx context.Context, loadBalancerID string, ignoredErrors ...[]uint32) (*api.LoadBalancerTargetList, error) {
	res, err := c.DPDKironcoreClient.ListLoadBalancerTargets(ctx, &dpdkproto.ListLoadBalancerTargetsRequest{
		LoadbalancerId: []byte(loadBalancerID),
	})
	if err != nil {
		return &api.LoadBalancerTargetList{}, err
	}
	if res.GetStatus().GetCode() != 0 {
		return &api.LoadBalancerTargetList{
			TypeMeta: api.TypeMeta{Kind: api.LoadBalancerTargetListKind},
			Status:   api.ProtoStatusToStatus(res.Status)}, errors.GetError(res.Status, ignoredErrors)
	}

	lbtargets := make([]api.LoadBalancerTarget, len(res.GetTargetIps()))
	for i, dpdkLBtarget := range res.GetTargetIps() {
		var lbtarget api.LoadBalancerTarget
		lbtarget.TypeMeta.Kind = api.LoadBalancerTargetKind
		lbtarget.Spec.TargetIP, err = api.ProtoIpAddressToNetIPAddr(dpdkLBtarget)
		if err != nil {
			return &api.LoadBalancerTargetList{}, err
		}
		lbtarget.LoadBalancerTargetMeta.LoadbalancerID = loadBalancerID

		lbtargets[i] = lbtarget
	}

	return &api.LoadBalancerTargetList{
		TypeMeta:                   api.TypeMeta{Kind: api.LoadBalancerTargetListKind},
		LoadBalancerTargetListMeta: api.LoadBalancerTargetListMeta{LoadBalancerID: loadBalancerID},
		Items:                      lbtargets,
		Status:                     api.ProtoStatusToStatus(res.Status),
	}, nil
}

func (c *client) CreateLoadBalancerTarget(ctx context.Context, lbtarget *api.LoadBalancerTarget, ignoredErrors ...[]uint32) (*api.LoadBalancerTarget, error) {
	if lbtarget == nil {
		return &api.LoadBalancerTarget{}, fmt.Errorf("error: input loadbalancer target cannot be nil")
	}
	res, err := c.DPDKironcoreClient.CreateLoadBalancerTarget(ctx, &dpdkproto.CreateLoadBalancerTargetRequest{
		LoadbalancerId: []byte(lbtarget.LoadBalancerTargetMeta.LoadbalancerID),
		TargetIp:       api.NetIPAddrToProtoIpAddress(lbtarget.Spec.TargetIP),
	})
	if err != nil {
		return &api.LoadBalancerTarget{}, err
	}
	retLBTarget := &api.LoadBalancerTarget{
		TypeMeta:               api.TypeMeta{Kind: api.LoadBalancerTargetKind},
		LoadBalancerTargetMeta: lbtarget.LoadBalancerTargetMeta,
		Status:                 api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retLBTarget, errors.GetError(res.Status, ignoredErrors)
	}
	retLBTarget.Spec = lbtarget.Spec
	return retLBTarget, nil
}

func (c *client) DeleteLoadBalancerTarget(ctx context.Context, lbid string, targetIP *netip.Addr, ignoredErrors ...[]uint32) (*api.LoadBalancerTarget, error) {
	res, err := c.DPDKironcoreClient.DeleteLoadBalancerTarget(ctx, &dpdkproto.DeleteLoadBalancerTargetRequest{
		LoadbalancerId: []byte(lbid),
		TargetIp:       api.NetIPAddrToProtoIpAddress(targetIP),
	})
	if err != nil {
		return &api.LoadBalancerTarget{}, err
	}
	retLBTarget := &api.LoadBalancerTarget{
		TypeMeta:               api.TypeMeta{Kind: api.LoadBalancerTargetKind},
		LoadBalancerTargetMeta: api.LoadBalancerTargetMeta{LoadbalancerID: lbid},
		Status:                 api.ProtoStatusToStatus(res.Status),
	}
	if res.Status.GetCode() != 0 {
		return retLBTarget, errors.GetError(res.Status, ignoredErrors)
	}
	return retLBTarget, nil
}

func (c *client) GetInterface(ctx context.Context, id string, ignoredErrors ...[]uint32) (*api.Interface, error) {
	res, err := c.DPDKironcoreClient.GetInterface(ctx, &dpdkproto.GetInterfaceRequest{
		InterfaceId: []byte(id),
	})
	if err != nil {
		return &api.Interface{}, err
	}
	if res.GetStatus().GetCode() != 0 {
		return &api.Interface{
			TypeMeta:      api.TypeMeta{Kind: api.InterfaceKind},
			InterfaceMeta: api.InterfaceMeta{ID: id},
			Status:        api.ProtoStatusToStatus(res.Status)}, errors.GetError(res.Status, ignoredErrors)
	}
	return api.ProtoInterfaceToInterface(res.GetInterface())
}

func (c *client) ListInterfaces(ctx context.Context, ignoredErrors ...[]uint32) (*api.InterfaceList, error) {
	res, err := c.DPDKironcoreClient.ListInterfaces(ctx, &dpdkproto.ListInterfacesRequest{})
	if err != nil {
		return &api.InterfaceList{}, err
	}
	if res.GetStatus().GetCode() != 0 {
		return &api.InterfaceList{
			TypeMeta: api.TypeMeta{Kind: api.InterfaceListKind},
			Status:   api.ProtoStatusToStatus(res.Status)}, errors.GetError(res.Status, ignoredErrors)
	}

	ifaces := make([]api.Interface, len(res.GetInterfaces()))
	for i, dpdkIface := range res.GetInterfaces() {
		iface, err := api.ProtoInterfaceToInterface(dpdkIface)
		if err != nil {
			return &api.InterfaceList{}, err
		}

		ifaces[i] = *iface
	}

	return &api.InterfaceList{
		TypeMeta: api.TypeMeta{Kind: api.InterfaceListKind},
		Items:    ifaces,
		Status:   api.ProtoStatusToStatus(res.Status),
	}, nil
}

func (c *client) CreateInterface(ctx context.Context, iface *api.Interface, ignoredErrors ...[]uint32) (*api.Interface, error) {
	if iface == nil {
		return &api.Interface{}, fmt.Errorf("error: input interface cannot be nil")
	}
	req := dpdkproto.CreateInterfaceRequest{
		InterfaceType:          dpdkproto.InterfaceType_VIRTUAL,
		InterfaceId:            []byte(iface.ID),
		Vni:                    iface.Spec.VNI,
		Ipv4Config:             api.NetIPAddrToProtoIPConfig(iface.Spec.IPv4),
		Ipv6Config:             api.NetIPAddrToProtoIPConfig(iface.Spec.IPv6),
		DeviceName:             iface.Spec.Device,
		MeteringParameters:     api.InterfaceMeteringParamsToProtoMeteringParams(iface.Spec.Metering),
		PreferredUnderlayRoute: api.NetIPAddrToByteSlice(iface.Spec.UnderlayRoute),
		Hostname:               iface.Spec.HostName,
		Encrypt:                iface.Spec.Encrypt,
	}
	if iface.Spec.PXE != nil {
		if iface.Spec.PXE.FileName != "" && iface.Spec.PXE.Server != "" {
			req.PxeConfig = &dpdkproto.PxeConfig{NextServer: iface.Spec.PXE.Server, BootFilename: iface.Spec.PXE.FileName}
		}
	}

	res, err := c.DPDKironcoreClient.CreateInterface(ctx, &req)
	if err != nil {
		return &api.Interface{}, err
	}
	retInterface := &api.Interface{
		TypeMeta:      iface.TypeMeta,
		InterfaceMeta: iface.InterfaceMeta,
		Status:        api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retInterface, errors.GetError(res.Status, ignoredErrors)
	}

	underlayRoute, err := netip.ParseAddr(string(res.GetUnderlayRoute()))
	if err != nil {
		return retInterface, fmt.Errorf("error parsing underlay route: %w", err)
	}
	retInterface.Spec = iface.Spec
	retInterface.Spec.UnderlayRoute = &underlayRoute
	retInterface.Spec.VirtualFunction = &api.VirtualFunction{
		Name: res.Vf.Name,
	}

	return retInterface, nil
}

func (c *client) DeleteInterface(ctx context.Context, id string, ignoredErrors ...[]uint32) (*api.Interface, error) {
	res, err := c.DPDKironcoreClient.DeleteInterface(ctx, &dpdkproto.DeleteInterfaceRequest{
		InterfaceId: []byte(id),
	})
	if err != nil {
		return &api.Interface{}, err
	}
	retInterface := &api.Interface{
		TypeMeta:      api.TypeMeta{Kind: api.InterfaceKind},
		InterfaceMeta: api.InterfaceMeta{ID: id},
		Status:        api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retInterface, errors.GetError(res.Status, ignoredErrors)
	}
	return retInterface, nil
}

func (c *client) GetVirtualIP(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.VirtualIP, error) {
	res, err := c.DPDKironcoreClient.GetVip(ctx, &dpdkproto.GetVipRequest{
		InterfaceId: []byte(interfaceID),
	})
	if err != nil {
		return &api.VirtualIP{}, err
	}
	if res.GetStatus().GetCode() != 0 {
		return &api.VirtualIP{
			TypeMeta:      api.TypeMeta{Kind: api.VirtualIPKind},
			VirtualIPMeta: api.VirtualIPMeta{InterfaceID: interfaceID},
			Status:        api.ProtoStatusToStatus(res.Status)}, errors.GetError(res.Status, ignoredErrors)
	}
	return api.ProtoVirtualIPToVirtualIP(interfaceID, res)
}

func (c *client) CreateVirtualIP(ctx context.Context, virtualIP *api.VirtualIP, ignoredErrors ...[]uint32) (*api.VirtualIP, error) {
	if virtualIP == nil {
		return &api.VirtualIP{}, fmt.Errorf("error: input virtual ip cannot be nil")
	}
	res, err := c.DPDKironcoreClient.CreateVip(ctx, &dpdkproto.CreateVipRequest{
		InterfaceId:            []byte(virtualIP.InterfaceID),
		VipIp:                  api.NetIPAddrToProtoIpAddress(virtualIP.Spec.IP),
		PreferredUnderlayRoute: api.NetIPAddrToByteSlice(virtualIP.Spec.UnderlayRoute),
	})
	if err != nil {
		return &api.VirtualIP{}, err
	}
	retVirtualIP := &api.VirtualIP{
		TypeMeta:      api.TypeMeta{Kind: api.VirtualIPKind},
		VirtualIPMeta: virtualIP.VirtualIPMeta,
		Spec: api.VirtualIPSpec{
			IP: virtualIP.Spec.IP,
		},
		Status: api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retVirtualIP, errors.GetError(res.Status, ignoredErrors)
	}
	underlayRoute, err := netip.ParseAddr(string(res.GetUnderlayRoute()))
	if err != nil {
		return retVirtualIP, fmt.Errorf("error parsing underlay route: %w", err)
	}
	retVirtualIP.Spec.UnderlayRoute = &underlayRoute
	return retVirtualIP, nil
}

func (c *client) DeleteVirtualIP(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.VirtualIP, error) {
	res, err := c.DPDKironcoreClient.DeleteVip(ctx, &dpdkproto.DeleteVipRequest{
		InterfaceId: []byte(interfaceID),
	})
	if err != nil {
		return &api.VirtualIP{}, err
	}
	retVirtualIP := &api.VirtualIP{
		TypeMeta:      api.TypeMeta{Kind: api.VirtualIPKind},
		VirtualIPMeta: api.VirtualIPMeta{InterfaceID: interfaceID},
		Status:        api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retVirtualIP, errors.GetError(res.Status, ignoredErrors)
	}
	return retVirtualIP, nil
}

func (c *client) ListPrefixes(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.PrefixList, error) {
	res, err := c.DPDKironcoreClient.ListPrefixes(ctx, &dpdkproto.ListPrefixesRequest{
		InterfaceId: []byte(interfaceID),
	})
	if err != nil {
		return &api.PrefixList{}, err
	}
	if res.GetStatus().GetCode() != 0 {
		return &api.PrefixList{
			TypeMeta: api.TypeMeta{Kind: api.PrefixListKind},
			Status:   api.ProtoStatusToStatus(res.Status)}, errors.GetError(res.Status, ignoredErrors)
	}

	prefixes := make([]api.Prefix, len(res.GetPrefixes()))
	for i, dpdkPrefix := range res.GetPrefixes() {
		prefix, err := api.ProtoPrefixToPrefix(interfaceID, dpdkPrefix)
		if err != nil {
			return &api.PrefixList{}, err
		}

		prefixes[i] = *prefix
	}

	return &api.PrefixList{
		TypeMeta:       api.TypeMeta{Kind: api.PrefixListKind},
		PrefixListMeta: api.PrefixListMeta{InterfaceID: interfaceID},
		Items:          prefixes,
		Status:         api.ProtoStatusToStatus(res.Status),
	}, nil
}

func (c *client) CreatePrefix(ctx context.Context, prefix *api.Prefix, ignoredErrors ...[]uint32) (*api.Prefix, error) {
	if prefix == nil {
		return &api.Prefix{}, fmt.Errorf("error: input prefix cannot be nil")
	}
	prefixAddr := prefix.Spec.Prefix.Addr()
	res, err := c.DPDKironcoreClient.CreatePrefix(ctx, &dpdkproto.CreatePrefixRequest{
		InterfaceId: []byte(prefix.InterfaceID),
		Prefix: &dpdkproto.Prefix{
			Ip:     api.NetIPAddrToProtoIpAddress(&prefixAddr),
			Length: uint32(prefix.Spec.Prefix.Bits()),
		},
		PreferredUnderlayRoute: api.NetIPAddrToByteSlice(prefix.Spec.UnderlayRoute),
	})
	if err != nil {
		return &api.Prefix{}, err
	}
	retPrefix := &api.Prefix{
		TypeMeta:   api.TypeMeta{Kind: api.PrefixKind},
		PrefixMeta: prefix.PrefixMeta,
		Spec:       api.PrefixSpec{Prefix: prefix.Spec.Prefix},
		Status:     api.ProtoStatusToStatus(res.Status),
	}

	if res.GetStatus().GetCode() != 0 {
		return retPrefix, errors.GetError(res.Status, ignoredErrors)
	}
	underlayRoute, err := netip.ParseAddr(string(res.GetUnderlayRoute()))
	if err != nil {
		return retPrefix, fmt.Errorf("error parsing underlay route: %w", err)
	}
	retPrefix.Spec.UnderlayRoute = &underlayRoute
	return retPrefix, nil
}

func (c *client) DeletePrefix(ctx context.Context, interfaceID string, prefix *netip.Prefix, ignoredErrors ...[]uint32) (*api.Prefix, error) {
	if prefix == nil {
		return &api.Prefix{}, fmt.Errorf("error: input prefix cannot be nil")
	}
	prefixAddr := prefix.Addr()
	res, err := c.DPDKironcoreClient.DeletePrefix(ctx, &dpdkproto.DeletePrefixRequest{
		InterfaceId: []byte(interfaceID),
		Prefix: &dpdkproto.Prefix{
			Ip:     api.NetIPAddrToProtoIpAddress(&prefixAddr),
			Length: uint32(prefix.Bits()),
		},
	})
	if err != nil {
		return &api.Prefix{}, err
	}
	retPrefix := &api.Prefix{
		TypeMeta:   api.TypeMeta{Kind: api.PrefixKind},
		PrefixMeta: api.PrefixMeta{InterfaceID: interfaceID},
		Spec:       api.PrefixSpec{Prefix: *prefix},
		Status:     api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retPrefix, errors.GetError(res.Status, ignoredErrors)
	}
	return retPrefix, nil
}

func (c *client) CreateRoute(ctx context.Context, route *api.Route, ignoredErrors ...[]uint32) (*api.Route, error) {
	if route == nil {
		return &api.Route{}, fmt.Errorf("error: input route cannot be nil")
	}
	if route.Spec.Prefix == nil {
		return &api.Route{}, fmt.Errorf("prefix needs to be specified")
	}
	if route.Spec.NextHop == nil {
		return &api.Route{}, fmt.Errorf("nextHop needs to be specified")
	}
	routePrefixAddr := route.Spec.Prefix.Addr()
	res, err := c.DPDKironcoreClient.CreateRoute(ctx, &dpdkproto.CreateRouteRequest{
		Vni: route.VNI,
		Route: &dpdkproto.Route{
			Weight: 100,
			Prefix: &dpdkproto.Prefix{
				Ip:     api.NetIPAddrToProtoIpAddress(&routePrefixAddr),
				Length: uint32(route.Spec.Prefix.Bits()),
			},
			NexthopVni:     route.Spec.NextHop.VNI,
			NexthopAddress: api.NetIPAddrToProtoIpAddress(route.Spec.NextHop.IP),
		},
	})
	if err != nil {
		return &api.Route{}, err
	}
	retRoute := &api.Route{
		TypeMeta:  api.TypeMeta{Kind: api.RouteKind},
		RouteMeta: route.RouteMeta,
		Spec: api.RouteSpec{
			Prefix:  route.Spec.Prefix,
			NextHop: &api.RouteNextHop{}},
		Status: api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retRoute, errors.GetError(res.Status, ignoredErrors)
	}
	retRoute.Spec = route.Spec
	return retRoute, nil
}

func (c *client) DeleteRoute(ctx context.Context, vni uint32, prefix *netip.Prefix, ignoredErrors ...[]uint32) (*api.Route, error) {
	if prefix == nil {
		return &api.Route{}, fmt.Errorf("error: input prefix cannot be nil")
	}
	routePrefixAddr := prefix.Addr()
	res, err := c.DPDKironcoreClient.DeleteRoute(ctx, &dpdkproto.DeleteRouteRequest{
		Vni: vni,
		Route: &dpdkproto.Route{
			Weight: 100,
			Prefix: &dpdkproto.Prefix{
				Ip:     api.NetIPAddrToProtoIpAddress(&routePrefixAddr),
				Length: uint32(prefix.Bits()),
			},
		},
	})
	if err != nil {
		return &api.Route{}, err
	}
	retRoute := &api.Route{
		TypeMeta:  api.TypeMeta{Kind: api.RouteKind},
		RouteMeta: api.RouteMeta{VNI: vni},
		Spec: api.RouteSpec{
			Prefix:  prefix,
			NextHop: &api.RouteNextHop{},
		},
		Status: api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retRoute, errors.GetError(res.Status, ignoredErrors)
	}
	return retRoute, nil
}

func (c *client) ListRoutes(ctx context.Context, vni uint32, ignoredErrors ...[]uint32) (*api.RouteList, error) {
	res, err := c.DPDKironcoreClient.ListRoutes(ctx, &dpdkproto.ListRoutesRequest{
		Vni: vni,
	})
	if err != nil {
		return &api.RouteList{}, err
	}
	if res.GetStatus().GetCode() != 0 {
		return &api.RouteList{
			TypeMeta: api.TypeMeta{Kind: api.RouteListKind},
			Status:   api.ProtoStatusToStatus(res.Status)}, errors.GetError(res.Status, ignoredErrors)
	}

	routes := make([]api.Route, len(res.GetRoutes()))
	for i, dpdkRoute := range res.GetRoutes() {
		route, err := api.ProtoRouteToRoute(vni, dpdkRoute)
		if err != nil {
			return &api.RouteList{}, err
		}

		routes[i] = *route
	}

	return &api.RouteList{
		TypeMeta:      api.TypeMeta{Kind: api.RouteListKind},
		RouteListMeta: api.RouteListMeta{VNI: vni},
		Items:         routes,
		Status:        api.ProtoStatusToStatus(res.Status),
	}, nil
}

func protoIpsecDirection(direction string) (dpdkproto.TrafficDirection, error) {
	switch strings.ToLower(direction) {
	case "ingress":
		return dpdkproto.TrafficDirection_INGRESS, nil
	case "egress":
		return dpdkproto.TrafficDirection_EGRESS, nil
	default:
		return 0, fmt.Errorf("invalid direction %q, expected ingress or egress", direction)
	}
}

func protoIpsecAlgorithm(algorithm string) (dpdkproto.IpsecAlgorithm, error) {
	// Both spellings are accepted so that what GetSecurityAssociation reports, which is the
	// protobuf enum name lowercased, can be handed straight back to a create.
	switch strings.ToLower(algorithm) {
	case "", "aes-128-gcm", "aes_128_gcm":
		return dpdkproto.IpsecAlgorithm_AES_128_GCM, nil
	case "aes-256-gcm", "aes_256_gcm":
		return dpdkproto.IpsecAlgorithm_AES_256_GCM, nil
	default:
		return 0, fmt.Errorf("invalid algorithm %q, expected aes-128-gcm or aes-256-gcm", algorithm)
	}
}

// The five fields that name an association travel together, on all three calls.
func protoSecurityAssociationId(id *api.SecurityAssociationMeta) (*dpdkproto.SecurityAssociationId, error) {
	direction, err := protoIpsecDirection(id.Direction)
	if err != nil {
		return nil, err
	}
	return &dpdkproto.SecurityAssociationId{
		Vni:         id.Vni,
		Spi:         id.Spi,
		Direction:   direction,
		SrcUnderlay: api.NetIPAddrToByteSlice(id.SrcUnderlay),
		DstUnderlay: api.NetIPAddrToByteSlice(id.DstUnderlay),
	}, nil
}

// What comes back is what is actually matched, i.e. masked to the supported prefix length.
func protoToSecurityAssociationMeta(id *dpdkproto.SecurityAssociationId) (*api.SecurityAssociationMeta, error) {
	src, err := netip.ParseAddr(string(id.GetSrcUnderlay()))
	if err != nil {
		return nil, fmt.Errorf("error parsing src_underlay: %w", err)
	}
	dst, err := netip.ParseAddr(string(id.GetDstUnderlay()))
	if err != nil {
		return nil, fmt.Errorf("error parsing dst_underlay: %w", err)
	}
	return &api.SecurityAssociationMeta{
		Vni:         id.GetVni(),
		Spi:         id.GetSpi(),
		Direction:   strings.ToLower(id.GetDirection().String()),
		SrcUnderlay: &src,
		DstUnderlay: &dst,
	}, nil
}

func (c *client) CreateSecurityAssociation(ctx context.Context, sa *api.SecurityAssociation, ignoredErrors ...[]uint32) (*api.SecurityAssociation, error) {
	if sa == nil {
		return &api.SecurityAssociation{}, fmt.Errorf("error: input security association cannot be nil")
	}
	id, err := protoSecurityAssociationId(&sa.SecurityAssociationMeta)
	if err != nil {
		return &api.SecurityAssociation{}, err
	}
	algorithm, err := protoIpsecAlgorithm(sa.Spec.Algorithm)
	if err != nil {
		return &api.SecurityAssociation{}, err
	}
	res, err := c.DPDKironcoreClient.CreateSecurityAssociation(ctx, &dpdkproto.CreateSecurityAssociationRequest{
		Id:           id,
		Algorithm:    algorithm,
		Key:          []byte(sa.Spec.Key),
		Salt:         []byte(sa.Spec.Salt),
		ReplayWindow: sa.Spec.ReplayWindow,
		Esn:          sa.Spec.Esn,
	})
	if err != nil {
		return &api.SecurityAssociation{}, err
	}
	retSa := &api.SecurityAssociation{
		TypeMeta:                api.TypeMeta{Kind: api.SecurityAssociationKind},
		SecurityAssociationMeta: sa.SecurityAssociationMeta,
		Spec:                    sa.Spec,
		Status:                  api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retSa, errors.GetError(res.Status, ignoredErrors)
	}
	return retSa, nil
}

func (c *client) DeleteSecurityAssociation(ctx context.Context, id *api.SecurityAssociationMeta, ignoredErrors ...[]uint32) (*api.SecurityAssociation, error) {
	protoId, err := protoSecurityAssociationId(id)
	if err != nil {
		return &api.SecurityAssociation{}, err
	}
	res, err := c.DPDKironcoreClient.DeleteSecurityAssociation(ctx, &dpdkproto.DeleteSecurityAssociationRequest{
		Id: protoId,
	})
	if err != nil {
		return &api.SecurityAssociation{}, err
	}
	retSa := &api.SecurityAssociation{
		TypeMeta:                api.TypeMeta{Kind: api.SecurityAssociationKind},
		SecurityAssociationMeta: *id,
		Status:                  api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retSa, errors.GetError(res.Status, ignoredErrors)
	}
	return retSa, nil
}

// Replace a live egress association with one built to the given parameters. 'id' names it as it
// stands, current wire SPI and all; everything in 'sa' is what it becomes, with nothing carried
// over from what is being replaced.
func (c *client) UpdateSecurityAssociation(ctx context.Context, id *api.SecurityAssociationMeta, sa *api.SecurityAssociationUpdate, ignoredErrors ...[]uint32) (*api.SecurityAssociation, error) {
	if sa == nil {
		return &api.SecurityAssociation{}, fmt.Errorf("error: input security association cannot be nil")
	}
	protoId, err := protoSecurityAssociationId(id)
	if err != nil {
		return &api.SecurityAssociation{}, err
	}
	algorithm, err := protoIpsecAlgorithm(sa.Spec.Algorithm)
	if err != nil {
		return &api.SecurityAssociation{}, err
	}
	res, err := c.DPDKironcoreClient.UpdateSecurityAssociation(ctx, &dpdkproto.UpdateSecurityAssociationRequest{
		Id:           protoId,
		NewSpi:       sa.NewSpi,
		Algorithm:    algorithm,
		Key:          []byte(sa.Spec.Key),
		Salt:         []byte(sa.Spec.Salt),
		ReplayWindow: sa.Spec.ReplayWindow,
		Esn:          sa.Spec.Esn,
	})
	if err != nil {
		return &api.SecurityAssociation{}, err
	}
	// what comes back is the association as it now is, which is the old name with the new SPI
	newMeta := *id
	newMeta.Spi = sa.NewSpi
	retSa := &api.SecurityAssociation{
		TypeMeta:                api.TypeMeta{Kind: api.SecurityAssociationKind},
		SecurityAssociationMeta: newMeta,
		Spec:                    sa.Spec,
		Status:                  api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retSa, errors.GetError(res.Status, ignoredErrors)
	}
	return retSa, nil
}

func (c *client) GetSecurityAssociation(ctx context.Context, id *api.SecurityAssociationMeta, ignoredErrors ...[]uint32) (*api.SecurityAssociation, error) {
	protoId, err := protoSecurityAssociationId(id)
	if err != nil {
		return &api.SecurityAssociation{}, err
	}
	res, err := c.DPDKironcoreClient.GetSecurityAssociation(ctx, &dpdkproto.GetSecurityAssociationRequest{
		Id: protoId,
	})
	if err != nil {
		return &api.SecurityAssociation{}, err
	}
	retSa := &api.SecurityAssociation{
		TypeMeta:                api.TypeMeta{Kind: api.SecurityAssociationKind},
		SecurityAssociationMeta: *id,
		Status:                  api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retSa, errors.GetError(res.Status, ignoredErrors)
	}

	meta, err := protoToSecurityAssociationMeta(res.GetId())
	if err != nil {
		return retSa, err
	}
	retSa.SecurityAssociationMeta = *meta
	retSa.Spec = api.SecurityAssociationSpec{
		Algorithm:    strings.ToLower(res.GetAlgorithm().String()),
		Key:          string(res.GetKey()),
		Salt:         string(res.GetSalt()),
		ReplayWindow: res.GetReplayWindow(),
		Esn:          res.GetEsn(),
	}
	return retSa, nil
}

func (c *client) ListSecurityAssociations(ctx context.Context, ignoredErrors ...[]uint32) (*api.SecurityAssociationList, error) {
	res, err := c.DPDKironcoreClient.ListSecurityAssociations(ctx, &dpdkproto.ListSecurityAssociationsRequest{})
	if err != nil {
		return &api.SecurityAssociationList{}, err
	}
	if res.GetStatus().GetCode() != 0 {
		return &api.SecurityAssociationList{
			TypeMeta: api.TypeMeta{Kind: api.SecurityAssociationListKind},
			Status:   api.ProtoStatusToStatus(res.Status)}, errors.GetError(res.Status, ignoredErrors)
	}

	sas := make([]api.SecurityAssociation, len(res.GetIds()))
	for i, id := range res.GetIds() {
		meta, err := protoToSecurityAssociationMeta(id)
		if err != nil {
			return &api.SecurityAssociationList{}, err
		}
		sas[i] = api.SecurityAssociation{
			TypeMeta:                api.TypeMeta{Kind: api.SecurityAssociationKind},
			SecurityAssociationMeta: *meta,
			Status:                  api.ProtoStatusToStatus(res.Status),
		}
	}
	return &api.SecurityAssociationList{
		TypeMeta: api.TypeMeta{Kind: api.SecurityAssociationListKind},
		Status:   api.ProtoStatusToStatus(res.Status),
		Items:    sas,
	}, nil
}

func (c *client) GetNat(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.Nat, error) {
	res, err := c.DPDKironcoreClient.GetNat(ctx, &dpdkproto.GetNatRequest{InterfaceId: []byte(interfaceID)})
	if err != nil {
		return &api.Nat{}, err
	}
	if res.GetStatus().GetCode() != 0 {
		return &api.Nat{
			TypeMeta: api.TypeMeta{Kind: api.NatKind},
			NatMeta:  api.NatMeta{InterfaceID: interfaceID},
			Status:   api.ProtoStatusToStatus(res.Status)}, errors.GetError(res.Status, ignoredErrors)
	}
	return api.ProtoNatToNat(res, interfaceID)
}

func (c *client) CreateNat(ctx context.Context, nat *api.Nat, ignoredErrors ...[]uint32) (*api.Nat, error) {
	if nat == nil {
		return &api.Nat{}, fmt.Errorf("error: input nat cannot be nil")
	}
	res, err := c.DPDKironcoreClient.CreateNat(ctx, &dpdkproto.CreateNatRequest{
		InterfaceId:            []byte(nat.NatMeta.InterfaceID),
		NatIp:                  api.NetIPAddrToProtoIpAddress(nat.Spec.NatIP),
		MinPort:                nat.Spec.MinPort,
		MaxPort:                nat.Spec.MaxPort,
		PreferredUnderlayRoute: api.NetIPAddrToByteSlice(nat.Spec.UnderlayRoute),
	})
	if err != nil {
		return &api.Nat{}, err
	}
	retNat := &api.Nat{
		TypeMeta: api.TypeMeta{Kind: api.NatKind},
		NatMeta:  nat.NatMeta,
		Status:   api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retNat, errors.GetError(res.Status, ignoredErrors)
	}

	underlayRoute, err := netip.ParseAddr(string(res.GetUnderlayRoute()))
	if err != nil {
		return retNat, fmt.Errorf("error parsing underlay route: %w", err)
	}

	retNat.Spec = nat.Spec
	retNat.Spec.UnderlayRoute = &underlayRoute
	return retNat, nil
}

func (c *client) DeleteNat(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.Nat, error) {
	res, err := c.DPDKironcoreClient.DeleteNat(ctx, &dpdkproto.DeleteNatRequest{
		InterfaceId: []byte(interfaceID),
	})
	if err != nil {
		return &api.Nat{}, err
	}
	retNat := &api.Nat{
		TypeMeta: api.TypeMeta{Kind: api.NatKind},
		NatMeta:  api.NatMeta{InterfaceID: interfaceID},
		Status:   api.ProtoStatusToStatus(res.Status),
	}
	if res.Status.GetCode() != 0 {
		return retNat, errors.GetError(res.Status, ignoredErrors)
	}
	return retNat, nil
}

func (c *client) ListLocalNats(ctx context.Context, natIP *netip.Addr, ignoredErrors ...[]uint32) (*api.NatList, error) {
	return c.ListNats(ctx, natIP, "local", ignoredErrors...)
}

func (c *client) CreateNeighborNat(ctx context.Context, nNat *api.NeighborNat, ignoredErrors ...[]uint32) (*api.NeighborNat, error) {
	if nNat == nil {
		return &api.NeighborNat{}, fmt.Errorf("error: input neighbor nat cannot be nil")
	}
	if nNat.Spec.UnderlayRoute == nil {
		return &api.NeighborNat{}, fmt.Errorf("underlayRoute needs to be specified")
	}
	res, err := c.DPDKironcoreClient.CreateNeighborNat(ctx, &dpdkproto.CreateNeighborNatRequest{
		NatIp:         api.NetIPAddrToProtoIpAddress(nNat.NatIP),
		Vni:           nNat.Spec.Vni,
		MinPort:       nNat.Spec.MinPort,
		MaxPort:       nNat.Spec.MaxPort,
		UnderlayRoute: []byte(nNat.Spec.UnderlayRoute.String()),
	})
	if err != nil {
		return &api.NeighborNat{}, err
	}
	retnNat := &api.NeighborNat{
		TypeMeta:        api.TypeMeta{Kind: api.NeighborNatKind},
		NeighborNatMeta: nNat.NeighborNatMeta,
		Status:          api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retnNat, errors.GetError(res.Status, ignoredErrors)
	}
	retnNat.Spec = nNat.Spec
	return retnNat, nil
}

func (c *client) ListNats(ctx context.Context, natIP *netip.Addr, natType string, ignoredErrors ...[]uint32) (*api.NatList, error) {
	var nType int32
	switch strings.ToLower(natType) {
	case "local", "1":
		nType = 1
	case "neigh", "2", "neighbor":
		nType = 2
	case "any", "0", "":
		nType = 0
	default:
		return &api.NatList{}, fmt.Errorf("nat type can be only: Any = 0/Local = 1/Neigh(bor) = 2")
	}

	req := api.NetIPAddrToProtoIpAddress(natIP)
	// nat type not defined, try both types
	var natEntries []*dpdkproto.NatEntry
	var status *dpdkproto.Status
	var err error
	switch nType {
	case 0:
		res1, err1 := c.DPDKironcoreClient.ListLocalNats(ctx, &dpdkproto.ListLocalNatsRequest{NatIp: req})
		if err1 != nil {
			return &api.NatList{}, err1
		}
		res2, err2 := c.DPDKironcoreClient.ListNeighborNats(ctx, &dpdkproto.ListNeighborNatsRequest{NatIp: req})
		if err2 != nil {
			return &api.NatList{}, err2
		}
		natEntries = append(natEntries, res1.NatEntries...)
		natEntries = append(natEntries, res2.NatEntries...)
	case 1:
		res, err := c.DPDKironcoreClient.ListLocalNats(ctx, &dpdkproto.ListLocalNatsRequest{NatIp: req})
		if err != nil {
			return &api.NatList{}, err
		}
		if res.GetStatus().GetCode() != 0 {
			return &api.NatList{
				TypeMeta: api.TypeMeta{Kind: api.NatListKind},
				Status:   api.ProtoStatusToStatus(res.Status)}, errors.GetError(res.Status, ignoredErrors)
		}
		natEntries = res.GetNatEntries()
		status = res.Status
	case 2:
		res, err := c.DPDKironcoreClient.ListNeighborNats(ctx, &dpdkproto.ListNeighborNatsRequest{NatIp: req})
		if err != nil {
			return &api.NatList{}, err
		}
		if res.GetStatus().GetCode() != 0 {
			return &api.NatList{
				TypeMeta: api.TypeMeta{Kind: api.NatListKind},
				Status:   api.ProtoStatusToStatus(res.Status)}, errors.GetError(res.Status, ignoredErrors)
		}
		natEntries = res.GetNatEntries()
		status = res.Status
	}

	var nats = make([]api.Nat, len(natEntries))
	var nat api.Nat
	for i, natEntry := range natEntries {
		var underlayRoute, natIP, nattedIP netip.Addr
		if natEntry.GetUnderlayRoute() != nil {
			underlayRoute, err = netip.ParseAddr(string(natEntry.GetUnderlayRoute()))
			if err != nil {
				return &api.NatList{}, fmt.Errorf("error parsing underlay route: %w", err)
			}
			nat.Spec.UnderlayRoute = &underlayRoute
			nat.Spec.NatIP = nil // "natted" IP, i.e. local NIC IP is not applicable for neighnats
			nat.Kind = api.NeighborNatKind
		} else if natEntry.GetNatIp() != nil {
			nattedIP, err = netip.ParseAddr(string(natEntry.GetNatIp().GetAddress()))
			if err != nil {
				return &api.NatList{}, fmt.Errorf("error parsing natted ip: %w", err)
			}
			nat.Spec.NatIP = &nattedIP
			nat.Kind = api.NatKind
		}
		if natEntry.GetActualNatIp() != nil {
			natIP, err = netip.ParseAddr(string(natEntry.GetActualNatIp().GetAddress()))
			if err != nil {
				return &api.NatList{}, fmt.Errorf("error parsing nat ip: %w", err)
			}
			nat.Spec.ActualNatIP = &natIP
		}
		nat.Spec.MinPort = natEntry.MinPort
		nat.Spec.MaxPort = natEntry.MaxPort
		nat.Spec.Vni = natEntry.Vni
		nats[i] = nat
	}
	return &api.NatList{
		TypeMeta:    api.TypeMeta{Kind: api.NatListKind},
		NatListMeta: api.NatListMeta{NatIP: natIP, NatType: natType},
		Items:       nats,
		Status:      api.ProtoStatusToStatus(status),
	}, nil
}

func (c *client) DeleteNeighborNat(ctx context.Context, neigbhorNat *api.NeighborNat, ignoredErrors ...[]uint32) (*api.NeighborNat, error) {
	if neigbhorNat == nil {
		return &api.NeighborNat{}, fmt.Errorf("error: input neighbor nat cannot be nil")
	}
	res, err := c.DPDKironcoreClient.DeleteNeighborNat(ctx, &dpdkproto.DeleteNeighborNatRequest{
		NatIp:   api.NetIPAddrToProtoIpAddress(neigbhorNat.NatIP),
		Vni:     neigbhorNat.Spec.Vni,
		MinPort: neigbhorNat.Spec.MinPort,
		MaxPort: neigbhorNat.Spec.MaxPort,
	})
	if err != nil {
		return &api.NeighborNat{}, err
	}
	nnat := &api.NeighborNat{
		TypeMeta:        api.TypeMeta{Kind: api.NeighborNatKind},
		NeighborNatMeta: neigbhorNat.NeighborNatMeta,
		Status:          api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return nnat, errors.GetError(res.Status, ignoredErrors)
	}
	return nnat, nil
}

func (c *client) ListNeighborNats(ctx context.Context, natIP *netip.Addr, ignoredErrors ...[]uint32) (*api.NatList, error) {
	return c.ListNats(ctx, natIP, "neigh", ignoredErrors...)
}

func (c *client) ListFirewallRules(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.FirewallRuleList, error) {
	res, err := c.DPDKironcoreClient.ListFirewallRules(ctx, &dpdkproto.ListFirewallRulesRequest{
		InterfaceId: []byte(interfaceID),
	})
	if err != nil {
		return &api.FirewallRuleList{}, err
	}
	if res.GetStatus().GetCode() != 0 {
		return &api.FirewallRuleList{
			TypeMeta: api.TypeMeta{Kind: api.FirewallRuleListKind},
			Status:   api.ProtoStatusToStatus(res.Status)}, errors.GetError(res.Status, ignoredErrors)
	}

	fwRules := make([]api.FirewallRule, len(res.GetRules()))
	for i, dpdkFwRule := range res.GetRules() {
		fwRule, err := api.ProtoFwRuleToFwRule(dpdkFwRule, interfaceID)
		if err != nil {
			return &api.FirewallRuleList{}, err
		}
		fwRules[i] = *fwRule
	}

	return &api.FirewallRuleList{
		TypeMeta:             api.TypeMeta{Kind: api.FirewallRuleListKind},
		FirewallRuleListMeta: api.FirewallRuleListMeta{InterfaceID: interfaceID},
		Items:                fwRules,
		Status:               api.ProtoStatusToStatus(res.Status),
	}, nil
}

func (c *client) CreateFirewallRule(ctx context.Context, fwRule *api.FirewallRule, ignoredErrors ...[]uint32) (*api.FirewallRule, error) {
	if fwRule == nil {
		return &api.FirewallRule{}, fmt.Errorf("error: input firewall rule cannot be nil")
	}

	var action, direction uint8

	switch strings.ToLower(fwRule.Spec.FirewallAction) {
	case "accept", "allow", "1":
		action = 1
		fwRule.Spec.FirewallAction = "Accept"
	case "drop", "deny", "0":
		action = 0
		fwRule.Spec.FirewallAction = "Drop"
	default:
		return &api.FirewallRule{}, fmt.Errorf("firewall action can be only: drop/deny/0|accept/allow/1")
	}

	switch strings.ToLower(fwRule.Spec.TrafficDirection) {
	case "ingress", "0":
		direction = 0
		fwRule.Spec.TrafficDirection = "Ingress"
	case "egress", "1":
		direction = 1
		fwRule.Spec.TrafficDirection = "Egress"
	default:
		return &api.FirewallRule{}, fmt.Errorf("traffic direction can be only: Ingress = 0/Egress = 1")
	}

	if fwRule.Spec.SourcePrefix == nil {
		return &api.FirewallRule{}, fmt.Errorf("source prefix needs to be specified")
	}
	fwRuleSrcPrefixAddr := fwRule.Spec.SourcePrefix.Addr()
	if fwRule.Spec.DestinationPrefix == nil {
		return &api.FirewallRule{}, fmt.Errorf("destination prefix needs to be specified")
	}
	fwRuleDstPrefixAddr := fwRule.Spec.DestinationPrefix.Addr()
	req := dpdkproto.CreateFirewallRuleRequest{
		InterfaceId: []byte(fwRule.FirewallRuleMeta.InterfaceID),
		Rule: &dpdkproto.FirewallRule{
			Id:        []byte(fwRule.Spec.RuleID),
			Direction: dpdkproto.TrafficDirection(direction),
			Action:    dpdkproto.FirewallAction(action),
			Priority:  fwRule.Spec.Priority,
			SourcePrefix: &dpdkproto.Prefix{
				Ip:     api.NetIPAddrToProtoIpAddress(&fwRuleSrcPrefixAddr),
				Length: uint32(fwRule.Spec.SourcePrefix.Bits()),
			},
			DestinationPrefix: &dpdkproto.Prefix{
				Ip:     api.NetIPAddrToProtoIpAddress(&fwRuleDstPrefixAddr),
				Length: uint32(fwRule.Spec.DestinationPrefix.Bits()),
			},
			ProtocolFilter: fwRule.Spec.ProtocolFilter,
		},
	}

	res, err := c.DPDKironcoreClient.CreateFirewallRule(ctx, &req)
	if err != nil {
		return &api.FirewallRule{}, err
	}
	retFwrule := &api.FirewallRule{
		TypeMeta:         api.TypeMeta{Kind: api.FirewallRuleKind},
		FirewallRuleMeta: api.FirewallRuleMeta{InterfaceID: fwRule.InterfaceID},
		Spec:             api.FirewallRuleSpec{RuleID: fwRule.Spec.RuleID},
		Status:           api.ProtoStatusToStatus(res.Status)}
	if res.GetStatus().GetCode() != 0 {
		return retFwrule, errors.GetError(res.Status, ignoredErrors)
	}
	retFwrule.Spec = fwRule.Spec
	return retFwrule, nil
}

func (c *client) GetFirewallRule(ctx context.Context, interfaceID string, ruleID string, ignoredErrors ...[]uint32) (*api.FirewallRule, error) {
	res, err := c.DPDKironcoreClient.GetFirewallRule(ctx, &dpdkproto.GetFirewallRuleRequest{
		InterfaceId: []byte(interfaceID),
		RuleId:      []byte(ruleID),
	})
	if err != nil {
		return &api.FirewallRule{}, err
	}
	if res.GetStatus().GetCode() != 0 {
		return &api.FirewallRule{
			TypeMeta:         api.TypeMeta{Kind: api.FirewallRuleKind},
			FirewallRuleMeta: api.FirewallRuleMeta{InterfaceID: interfaceID},
			Spec:             api.FirewallRuleSpec{RuleID: ruleID},
			Status:           api.ProtoStatusToStatus(res.Status),
		}, errors.GetError(res.Status, ignoredErrors)
	}

	return api.ProtoFwRuleToFwRule(res.Rule, interfaceID)
}

func (c *client) DeleteFirewallRule(ctx context.Context, interfaceID string, ruleID string, ignoredErrors ...[]uint32) (*api.FirewallRule, error) {
	res, err := c.DPDKironcoreClient.DeleteFirewallRule(ctx, &dpdkproto.DeleteFirewallRuleRequest{
		InterfaceId: []byte(interfaceID),
		RuleId:      []byte(ruleID),
	})
	if err != nil {
		return &api.FirewallRule{}, err
	}
	retFwrule := &api.FirewallRule{
		TypeMeta:         api.TypeMeta{Kind: api.FirewallRuleKind},
		FirewallRuleMeta: api.FirewallRuleMeta{InterfaceID: interfaceID},
		Spec:             api.FirewallRuleSpec{RuleID: ruleID},
		Status:           api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retFwrule, errors.GetError(res.Status, ignoredErrors)
	}
	return retFwrule, nil
}

func (c *client) GetFirewallParams(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.FirewallParams, error) {
	res, err := c.DPDKironcoreClient.GetFirewallParams(ctx, &dpdkproto.GetFirewallParamsRequest{
		InterfaceId: []byte(interfaceID),
	})
	if err != nil {
		return &api.FirewallParams{}, err
	}
	retFwParams := &api.FirewallParams{
		TypeMeta:           api.TypeMeta{Kind: api.FirewallParamsKind},
		FirewallParamsMeta: api.FirewallParamsMeta{InterfaceID: interfaceID},
		Status:             api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retFwParams, errors.GetError(res.Status, ignoredErrors)
	}
	retFwParams.Spec = *api.ProtoFirewallParamsToInterfaceFirewallParams(res.GetFirewallParams())
	return retFwParams, nil
}

func (c *client) SetFirewallParams(ctx context.Context, fwParams *api.FirewallParams, ignoredErrors ...[]uint32) (*api.FirewallParams, error) {
	if fwParams == nil {
		return &api.FirewallParams{}, fmt.Errorf("error: input firewall params cannot be nil")
	}

	// The proto default is "enabled", so an unknown state must not silently fall back to it
	fwState, ok := dpdkproto.FirewallState_value[strings.ToUpper(fwParams.Spec.FirewallState)]
	if !ok {
		return &api.FirewallParams{}, fmt.Errorf("firewall state can be only: %s|%s",
			dpdkproto.FirewallState_ENABLED, dpdkproto.FirewallState_DISABLED)
	}

	res, err := c.DPDKironcoreClient.SetFirewallParams(ctx, &dpdkproto.SetFirewallParamsRequest{
		InterfaceId:    []byte(fwParams.InterfaceID),
		FirewallParams: &dpdkproto.FirewallParams{FirewallState: dpdkproto.FirewallState(fwState)},
	})
	if err != nil {
		return &api.FirewallParams{}, err
	}
	retFwParams := &api.FirewallParams{
		TypeMeta:           api.TypeMeta{Kind: api.FirewallParamsKind},
		FirewallParamsMeta: api.FirewallParamsMeta{InterfaceID: fwParams.InterfaceID},
		Spec:               api.FirewallParamsSpec{FirewallState: dpdkproto.FirewallState(fwState).String()},
		Status:             api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retFwParams, errors.GetError(res.Status, ignoredErrors)
	}
	return retFwParams, nil
}

func (c *client) CheckInitialized(ctx context.Context, ignoredErrors ...[]uint32) (*api.Initialized, error) {
	res, err := c.DPDKironcoreClient.CheckInitialized(ctx, &dpdkproto.CheckInitializedRequest{})
	if err != nil {
		return &api.Initialized{}, err
	}
	retInitialized := &api.Initialized{
		TypeMeta: api.TypeMeta{Kind: api.InitializedKind},
		Status:   api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retInitialized, errors.GetError(res.Status, ignoredErrors)
	}
	retInitialized.Spec.UUID = res.Uuid
	return retInitialized, nil
}

func (c *client) Initialize(ctx context.Context, ignoredErrors ...[]uint32) (*api.Initialized, error) {
	res, err := c.DPDKironcoreClient.Initialize(ctx, &dpdkproto.InitializeRequest{})
	if err != nil {
		return &api.Initialized{}, err
	}
	retInit := &api.Initialized{
		TypeMeta: api.TypeMeta{Kind: api.InitializedKind},
		Status:   api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retInit, errors.GetError(res.Status, ignoredErrors)
	}
	retInit.Spec.UUID = res.Uuid
	return retInit, nil
}

func (c *client) GetVni(ctx context.Context, vni uint32, vniType uint8, ignoredErrors ...[]uint32) (*api.Vni, error) {
	res, err := c.DPDKironcoreClient.CheckVniInUse(ctx, &dpdkproto.CheckVniInUseRequest{
		Vni:  vni,
		Type: dpdkproto.VniType(vniType),
	})
	if err != nil {
		return &api.Vni{}, err
	}
	retVni := &api.Vni{
		TypeMeta: api.TypeMeta{Kind: api.VniKind},
		VniMeta:  api.VniMeta{VNI: vni, VniType: vniType},
		Status:   api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retVni, errors.GetError(res.Status, ignoredErrors)
	}
	retVni.Spec.InUse = res.InUse
	return retVni, nil
}

func (c *client) ResetVni(ctx context.Context, vni uint32, vniType uint8, ignoredErrors ...[]uint32) (*api.Vni, error) {
	res, err := c.DPDKironcoreClient.ResetVni(ctx, &dpdkproto.ResetVniRequest{
		Vni:  vni,
		Type: dpdkproto.VniType(vniType),
	})
	if err != nil {
		return &api.Vni{}, err
	}
	retVni := &api.Vni{
		TypeMeta: api.TypeMeta{Kind: api.VniKind},
		VniMeta:  api.VniMeta{VNI: vni, VniType: vniType},
		Status:   api.ProtoStatusToStatus(res.Status),
	}
	if res.GetStatus().GetCode() != 0 {
		return retVni, errors.GetError(res.Status, ignoredErrors)
	}
	return retVni, nil
}

func (c *client) GetVersion(ctx context.Context, version *api.Version, ignoredErrors ...[]uint32) (*api.Version, error) {
	if version == nil {
		return &api.Version{}, fmt.Errorf("error: input version cannot be nil")
	}
	version.ClientProtocol = strings.TrimSpace(dpdkproto.GeneratedFrom)
	res, err := c.DPDKironcoreClient.GetVersion(ctx, &dpdkproto.GetVersionRequest{
		ClientProtocol: version.ClientProtocol,
		ClientName:     version.ClientName,
		ClientVersion:  version.ClientVersion,
	})
	if err != nil {
		return &api.Version{}, err
	}
	version.Status = api.ProtoStatusToStatus(res.Status)
	if res.GetStatus().GetCode() != 0 {
		return version, errors.GetError(res.Status, ignoredErrors)
	}
	version.Spec.ServiceProtocol = res.ServiceProtocol
	version.Spec.ServiceVersion = res.ServiceVersion
	return version, nil
}

func (c *client) CaptureStart(ctx context.Context, capture *api.CaptureStart, ignoredErrors ...[]uint32) (*api.CaptureStart, error) {
	if capture == nil {
		return &api.CaptureStart{}, fmt.Errorf("error: input capture cannot be nil")
	}

	var interfaces = make([]*dpdkproto.CapturedInterface, 0, len(capture.Spec.Interfaces))

	for _, iface := range capture.Spec.Interfaces {
		protoInterface := &dpdkproto.CapturedInterface{}

		captureIfacetype, err := api.CaptureIfaceTypeToProtoIfaceType(iface.InterfaceType)
		if err != nil {
			fmt.Printf("error converting interface type for interface %s\n", iface.InterfaceInfo)
			continue
		}

		protoInterface.InterfaceType = captureIfacetype
		err = api.FillCaptureIfaceInfo(iface.InterfaceInfo, protoInterface)
		if err != nil {
			fmt.Printf("error filling interface info for interface %s\n", iface.InterfaceInfo)
			continue
		}

		interfaces = append(interfaces, protoInterface)
	}

	res, err := c.DPDKironcoreClient.CaptureStart(ctx, &dpdkproto.CaptureStartRequest{
		CaptureConfig: &dpdkproto.CaptureConfig{
			SinkNodeIp: api.NetIPAddrToProtoIpAddress(capture.CaptureStartMeta.Config.SinkNodeIP),
			UdpSrcPort: capture.CaptureStartMeta.Config.UdpSrcPort,
			UdpDstPort: capture.CaptureStartMeta.Config.UdpDstPort,
			Interfaces: interfaces,
		},
	})

	if err != nil {
		return &api.CaptureStart{}, err
	}
	capture.Status = api.ProtoStatusToStatus(res.Status)
	if res.GetStatus().GetCode() != 0 {
		return capture, errors.GetError(res.Status, ignoredErrors)
	}

	return capture, nil
}

func (c *client) CaptureStop(ctx context.Context, ignoredErrors ...[]uint32) (*api.CaptureStop, error) {
	res, err := c.DPDKironcoreClient.CaptureStop(ctx, &dpdkproto.CaptureStopRequest{})
	if err != nil {
		return &api.CaptureStop{}, err
	}
	if res.GetStatus().GetCode() != 0 {
		return &api.CaptureStop{}, errors.GetError(res.Status, ignoredErrors)
	}

	capture := &api.CaptureStop{
		Spec: api.CaptureStopSpec{
			InterfaceCount: res.StoppedInterfaceCnt,
		},
		Status: api.ProtoStatusToStatus(res.Status),
	}

	return capture, nil
}

func (c *client) CaptureStatus(ctx context.Context, ignoredErrors ...[]uint32) (*api.CaptureStatus, error) {
	res, err := c.DPDKironcoreClient.CaptureStatus(ctx, &dpdkproto.CaptureStatusRequest{})
	if err != nil {
		return &api.CaptureStatus{}, err
	}
	if res.GetStatus().GetCode() != 0 {
		return &api.CaptureStatus{}, errors.GetError(res.Status, ignoredErrors)
	}

	if !res.IsActive {
		capture := &api.CaptureStatus{
			Spec: api.CaptureGetStatusSpec{
				OperationStatus: false,
			},
			Status: api.ProtoStatusToStatus(res.Status),
		}
		return capture, nil
	}

	capture_interfaces := make([]api.CaptureInterface, len(res.CaptureConfig.Interfaces))
	for i, cap_iface := range res.CaptureConfig.Interfaces {
		capture_interfaces[i].InterfaceType, err = api.ProtoIfaceTypeToCaptureIfaceType(cap_iface.InterfaceType)
		if err != nil {
			return &api.CaptureStatus{}, err
		}
		capture_interfaces[i].InterfaceInfo, err = api.ProtoIfaceInfoToCaptureIfaceInfo(cap_iface)
		if err != nil {
			return &api.CaptureStatus{}, err
		}
	}

	sink_ip, err := api.ProtoIpAddressToNetIPAddr(res.CaptureConfig.SinkNodeIp)
	if err != nil {
		return &api.CaptureStatus{}, err
	}

	capture := &api.CaptureStatus{
		Spec: api.CaptureGetStatusSpec{
			OperationStatus: true,
			Config: api.CaptureConfig{
				SinkNodeIP: sink_ip,
				UdpSrcPort: res.CaptureConfig.UdpSrcPort,
				UdpDstPort: res.CaptureConfig.UdpDstPort,
			},
			Interfaces: capture_interfaces,
		},
		Status: api.ProtoStatusToStatus(res.Status),
	}

	return capture, nil
}

// encryptionResult names the interface the call was about, so that a failure is reportable
// without the caller having to remember what it asked for.
func encryptionResult(interfaceID string, encrypt bool, status *dpdkproto.Status) *api.InterfaceEncryption {
	return &api.InterfaceEncryption{
		TypeMeta:                api.TypeMeta{Kind: api.InterfaceEncryptionKind},
		InterfaceEncryptionMeta: api.InterfaceEncryptionMeta{InterfaceID: interfaceID},
		Spec:                    api.InterfaceEncryptionSpec{Encrypt: encrypt},
		Status:                  api.ProtoStatusToStatus(status),
	}
}

func (c *client) EnableInterfaceEncryption(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.InterfaceEncryption, error) {
	res, err := c.DPDKironcoreClient.EnableInterfaceEncryption(ctx, &dpdkproto.EnableInterfaceEncryptionRequest{
		InterfaceId: []byte(interfaceID),
	})
	if err != nil {
		return &api.InterfaceEncryption{}, err
	}
	retEncryption := encryptionResult(interfaceID, true, res.Status)
	if res.GetStatus().GetCode() != 0 {
		return retEncryption, errors.GetError(res.Status, ignoredErrors)
	}
	return retEncryption, nil
}

func (c *client) DisableInterfaceEncryption(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.InterfaceEncryption, error) {
	res, err := c.DPDKironcoreClient.DisableInterfaceEncryption(ctx, &dpdkproto.DisableInterfaceEncryptionRequest{
		InterfaceId: []byte(interfaceID),
	})
	if err != nil {
		return &api.InterfaceEncryption{}, err
	}
	retEncryption := encryptionResult(interfaceID, false, res.Status)
	if res.GetStatus().GetCode() != 0 {
		return retEncryption, errors.GetError(res.Status, ignoredErrors)
	}
	return retEncryption, nil
}

func (c *client) GetInterfaceEncryption(ctx context.Context, interfaceID string, ignoredErrors ...[]uint32) (*api.InterfaceEncryption, error) {
	res, err := c.DPDKironcoreClient.GetInterfaceEncryption(ctx, &dpdkproto.GetInterfaceEncryptionRequest{
		InterfaceId: []byte(interfaceID),
	})
	if err != nil {
		return &api.InterfaceEncryption{}, err
	}
	retEncryption := encryptionResult(interfaceID, res.GetEncrypt(), res.Status)
	if res.GetStatus().GetCode() != 0 {
		return retEncryption, errors.GetError(res.Status, ignoredErrors)
	}
	return retEncryption, nil
}
