package model

type IOCountersStat struct {
	Name        string `json:"name"`        // interface name
	BytesSent   uint64 `json:"bytesSent"`   // number of bytes sent
	BytesRecv   uint64 `json:"bytesRecv"`   // number of bytes received
	PacketsSent uint64 `json:"packetsSent"` // number of packets sent
	PacketsRecv uint64 `json:"packetsRecv"` // number of packets received
	Errin       uint64 `json:"errin"`       // total number of errors while receiving
	Errout      uint64 `json:"errout"`      // total number of errors while sending
	Dropin      uint64 `json:"dropin"`      // total number of incoming packets which were dropped
	Dropout     uint64 `json:"dropout"`     // total number of outgoing packets which were dropped (always 0 on OSX and BSD)
	Fifoin      uint64 `json:"fifoin"`      // total number of FIFO buffers errors while receiving
	Fifoout     uint64 `json:"fifoout"`     // total number of FIFO buffers errors while sending
	State       string `json:"state"`
	Time        int64  `json:"time"`
}

type HostNetworkFeatures struct {
	Port53Free             bool `json:"port53_free"`
	Port53InUseByContainer bool `json:"port53_in_use_by_container"`
	IPForward              bool `json:"ip_forward"`
	BBREnabled             bool `json:"bbr_enabled"`
}

type UpdateHostNetworkFeaturesReq struct {
	Port53Free *bool `json:"port53_free,omitempty"`
	IPForward  *bool `json:"ip_forward,omitempty"`
}

type NetInterfaceConfig struct {
	Interface  string `json:"interface"`
	Mode       string `json:"mode"`        // "dhcp" | "static"
	IPAddress  string `json:"ip_address"`  // ej. "192.168.66.200"
	SubnetMask string `json:"subnet_mask"` // ej. "255.255.255.0"
	CIDR       int    `json:"cidr"`        // ej. 24
	Gateway    string `json:"gateway"`     // ej. "192.168.66.1"
	DNS        string `json:"dns"`         // ej. "192.168.66.1, 1.1.1.1"
	MAC        string `json:"mac"`
}

type UpdateNetInterfaceConfigReq struct {
	Interface  string `json:"interface"`
	Mode       string `json:"mode"`        // "dhcp" | "static"
	IPAddress  string `json:"ip_address"`  // requerido si mode == "static"
	SubnetMask string `json:"subnet_mask"` // requerido si mode == "static" (ej. "255.255.255.0" o CIDR)
	Gateway    string `json:"gateway"`     // requerido si mode == "static"
	DNS        string `json:"dns"`         // opcional/recomendado si mode == "static"
}

type ZeroTierNetwork struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Status            string   `json:"status"`
	Type              string   `json:"type"`
	MAC               string   `json:"mac"`
	Device            string   `json:"device"`
	AssignedAddresses []string `json:"assigned_addresses"`
	IPv4Addresses     []string `json:"ipv4_addresses"`
}

type ZeroTierStatus struct {
	Installed bool              `json:"installed"`
	Running   bool              `json:"running"`
	Online    bool              `json:"online"`
	NodeID    string            `json:"node_id"`
	Version   string            `json:"version"`
	Networks  []ZeroTierNetwork `json:"networks"`
}

type ZeroTierServiceReq struct {
	Running bool `json:"running"`
}

type ZeroTierJoinReq struct {
	NetworkID string `json:"network_id"`
}

type SystemRoute struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Interface   string `json:"interface"`
	Metric      uint32 `json:"metric"`
	Protocol    string `json:"protocol"`
	Scope       string `json:"scope"`
	Managed     bool   `json:"managed"`
	Editable    bool   `json:"editable"`
}

type RouteReq struct {
	Interface   string `json:"interface"`
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Metric      uint32 `json:"metric"`
}

type UpdateRouteReq struct {
	Old RouteReq `json:"old"`
	New RouteReq `json:"new"`
}

type VlanConfig struct {
	Name         string `json:"name"` // e.g. "eth0.100"
	ConnectionID string `json:"connection_id"`
	Parent       string `json:"parent"`  // e.g. "eth0"
	VlanID       uint32 `json:"vlan_id"` // 1..4094
	Mode         string `json:"mode"`    // "dhcp" | "static" | "disabled"
	IPAddress    string `json:"ip_address"`
	SubnetMask   string `json:"subnet_mask"`
	CIDR         int    `json:"cidr"`
	Gateway      string `json:"gateway"`
	DNS          string `json:"dns"`
	Autoconnect  bool   `json:"autoconnect"`
	State        string `json:"state"` // "up" | "down" | "unknown"
	Managed      bool   `json:"managed"`
}

type CreateVlanReq struct {
	Parent      string `json:"parent"`
	VlanID      uint32 `json:"vlan_id"`
	Mode        string `json:"mode"` // "dhcp" | "static" | "disabled"
	IPAddress   string `json:"ip_address"`
	SubnetMask  string `json:"subnet_mask"` // CIDR like "24" or netmask like "255.255.255.0"
	Gateway     string `json:"gateway"`
	DNS         string `json:"dns"`
	Autoconnect *bool  `json:"autoconnect,omitempty"`
}

type UpdateVlanReq struct {
	Mode        string `json:"mode"` // "dhcp" | "static" | "disabled"
	IPAddress   string `json:"ip_address"`
	SubnetMask  string `json:"subnet_mask"`
	Gateway     string `json:"gateway"`
	DNS         string `json:"dns"`
	Autoconnect *bool  `json:"autoconnect,omitempty"`
}
