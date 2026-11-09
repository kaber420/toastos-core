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
