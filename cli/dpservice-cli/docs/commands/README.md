# dpservice-cli commands:

You can browse help for all commands starting in the main command [here](./dpservice-cli.md)

# Available commands:

Most of the validation is done on the server side (dpservice).
All parameters are validated based on their type (see below).
In some cases there is validation also on the client side (dpservice-cli) user is then notified with proper usage.

## Initialization/check for initialized service, check version and generating auto-completion:
```
init
get init
get version
completion [bash|zsh|fish|powershell]
```

## Create/delete/get/list network interfaces:
```
create interface --id=<string> --ipv4=<netip.Addr> --ipv6=<netip.Addr> --vni=<uint32> --device=<string>
delete interface --id=<string>
get interface --id=<string>
list interfaces --sort-by=<string>
```

## Create/delete/list routes (ip route equivalents):
```
create route --prefix=<netip.Prefix> --next-hop-vni=<uint32> --next-hop-ip=<netip.Addr> --vni=<uint32>
delete route --prefix=<netip.Prefix> --vni=<uint32>
list routes --vni=<uint32> --sort-by=<string>
```

## Create/delete/list prefixes (to route other IP ranges to a given interface):
```
create prefix --prefix=<netip.Prefix> --interface-id=<string>
delete prefix --prefix=<netip.Prefix> --interface-id=<string>
list prefixes --interface-id=<string> --sort-by=<string>
```

## Create/delete/list loadbalancers:
```
create loadbalancer --id=<string> --vni=<uint32> --vip=<netip.Addr> --lbports=<string>
delete loadbalancer --id=<string>
get loadbalancer --id=<string>
list loadbancers
```

## Create/delete/list loadbalancer backing IPs:
```
create lbtarget --target-ip=<netip.Addr> --lb-id=<string>
delete lbtarget --target-ip=<netip.Addr> --lb-id=<string>
list lbtargets --lb-id=<string> --sort-by=<string>
```

## Create/delete/list loadbalancer prefixes (call on loadbalancer targets so the public IP packets can reach them):
```
create lbprefix --prefix=<netip.Prefix> --interface-id=<string>
delete lbprefix --prefix=<netip.Prefix> --interface-id=<string>
list lbprefixes --interface-id=<string> --sort-by=<string>
```

## Create/delete/list a virtual IP for the interface (SNAT):
```
create virtualip --vip=<netip.Addr> --interface-id=<string>
delete virtualip --interface-id=<string>
get virtualip --interface-id=<string>
```

## Create/delete/list NAT IP (with port range) for the interface:
```
create nat --interface-id=<string> --nat-ip=<netip.Addr> --minport=<uint32> --maxport=<uint32>
delete nat --interface-id=<string>
get nat --interface-id=<string>
list nats --nat-ip=<netip.Addr> --sort-by=<string>
```

## Create/delete/list neighbors (dp-services) with the same NAT IP:
```
create neighbornat --nat-ip=<netip.Addr> --vni=<uint32> --minport=<uint32> --maxport=<uint32> --underlayroute=<netip.Addr>
delete neighbornat --nat-ip=<netip.Addr> --vni=<uint32> --minport=<uint32> --maxport=<uint32>
list nats --nat-ip=<netip.Addr> --nat-type=<string> --sort-by=<string>
```

## Create/delete/list firewall rules:
```
create fwrule --interface-id=<string> --action=<string> --direction=<string> --dst=<netip.Prefix> --priority=<uint32> --rule-id=<string> --src=<netip.Prefix> --protocol=<string> --src-port-min=<int32> --src-port-max=<int32> --dst-port-min=<int32> --dst-port-max=<int32> --icmp-type=<int32> --icmp-code=<int32>
delete firewallrule --rule-id=<string> --interface-id=<string>
get fwrule --rule-id=<string> --interface-id=<string>
list firewallrules --interface-id=<string> --sort-by=<string>
```

## Get/set firewall parameters of the interface:
```
get fwparams --interface-id=<string>
set fwparams --interface-id=<string> --firewall-state=<string>
```

## Create/delete/get/list/update IPsec Security Associations (dpservice started with --enable-ipsec):
```
create securityassociation --vni=<uint32> --spi=<uint32> --direction=<string> --src-underlay=<netip.Addr> --dst-underlay=<netip.Addr> --key=<string> --salt=<string> --algorithm=<string> --replay-window=<uint32> --esn
delete securityassociation --vni=<uint32> --spi=<uint32> --direction=<string> --src-underlay=<netip.Addr> --dst-underlay=<netip.Addr>
get securityassociation --vni=<uint32> --spi=<uint32> --direction=<string> --src-underlay=<netip.Addr> --dst-underlay=<netip.Addr>
list securityassociations --sort-by=<string>
update securityassociation --vni=<uint32> --spi=<uint32> --direction=<string> --src-underlay=<netip.Addr> --dst-underlay=<netip.Addr> --new-spi=<uint32> --key=<string> --salt=<string> --algorithm=<string> --esn
```

## Enable/disable/get IPsec encryption of an interface (also settable with create interface --encrypt):
```
encryption enable --interface-id=<string>
encryption disable --interface-id=<string>
encryption get --interface-id=<string>
```

## Get/reset vni:
```
get vni --vni=<uint32> --vni-type=<uint8>
reset vni --vni=<uint32> --vni-type=<uint8>
```
