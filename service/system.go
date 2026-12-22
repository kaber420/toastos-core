package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	net2 "net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/IceWhaleTech/CasaOS-Common/utils/command"
	exec2 "github.com/IceWhaleTech/CasaOS-Common/utils/exec"

	"github.com/IceWhaleTech/CasaOS-Common/utils/file"
	"github.com/IceWhaleTech/CasaOS-Common/utils/logger"
	"github.com/IceWhaleTech/CasaOS/common"
	"github.com/IceWhaleTech/CasaOS/model"
	"github.com/IceWhaleTech/CasaOS/pkg/config"
	"github.com/IceWhaleTech/CasaOS/pkg/utils/common_err"
	"github.com/IceWhaleTech/CasaOS/pkg/utils/httper"
	"github.com/IceWhaleTech/CasaOS/pkg/utils/ip_helper"
	"github.com/tidwall/gjson"
	"go.uber.org/zap"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/host"
	"github.com/shirou/gopsutil/v3/mem"
	"github.com/shirou/gopsutil/v3/net"
)

type SystemService interface {
	UpdateSystemVersion(version string)
	GetSystemConfigDebug() []string
	GetCasaOSLogs(lineNumber int) string
	UpdateAssist()
	UpSystemPort(port string)
	GetTimeZone() string
	UpAppOrderFile(str, id string)
	GetAppOrderFile(id string) []byte
	GetNet(physics bool) []string
	GetNetInfo() []net.IOCountersStat
	GetCpuCoreNum() int
	GetCpuPercent() float64
	GetMemInfo() map[string]interface{}
	GetCpuInfo() []cpu.InfoStat
	GetDirPath(path string) ([]model.Path, error)
	GetDirPathOne(path string) (m model.Path)
	GetNetState(name string) string
	GetDiskInfo() *disk.UsageStat
	GetSysInfo() host.InfoStat
	GetDeviceTree() string
	GetDeviceInfo() model.DeviceInfo
	CreateFile(path string) (int, error)
	RenameFile(oldF, newF string) (int, error)
	MkdirAll(path string) (int, error)
	GetCPUTemperature() int
	GetCPUPower() map[string]string
	GetMacAddress() (string, error)
	SystemReboot() error
	SystemShutdown() error
	GetSystemEntry() string
	GenreateSystemEntry()
	GetHostNetworkFeatures() model.HostNetworkFeatures
	UpdateHostNetworkFeatures(req model.UpdateHostNetworkFeaturesReq) (model.HostNetworkFeatures, int, error)
	GetNetInterfacesConfig() ([]model.NetInterfaceConfig, error)
	UpdateNetInterfaceConfig(req model.UpdateNetInterfaceConfigReq) (model.NetInterfaceConfig, error)
	GetSystemRoutes() ([]model.SystemRoute, error)
	AddSystemRoute(req model.RouteReq) ([]model.SystemRoute, error)
	UpdateSystemRoute(req model.UpdateRouteReq) ([]model.SystemRoute, error)
	DeleteSystemRoute(req model.RouteReq) ([]model.SystemRoute, error)
	GetSystemVlans() ([]model.VlanConfig, error)
	CreateSystemVlan(req model.CreateVlanReq) ([]model.VlanConfig, error)
	UpdateSystemVlan(name string, req model.UpdateVlanReq) ([]model.VlanConfig, error)
	DeleteSystemVlan(name string) ([]model.VlanConfig, error)
	GetZeroTierStatus() model.ZeroTierStatus
	InstallZeroTier() (model.ZeroTierStatus, error)
	SetZeroTierServiceState(running bool) (model.ZeroTierStatus, error)
	JoinZeroTierNetwork(networkID string) (model.ZeroTierStatus, error)
	LeaveZeroTierNetwork(networkID string) (model.ZeroTierStatus, error)
	GetOpenPorts() ([]model.OpenPortEntry, error)
}
type systemService struct {
	cpuInfoOnce    sync.Once
	cpuInfo        []cpu.InfoStat
	cpuCoreOnce    sync.Once
	cpuCoreNum     int
	cpuModelOnce   sync.Once
	cpuModel       string
	deviceTreeOnce sync.Once
	deviceTree     string
}

func (c *systemService) GetDeviceInfo() model.DeviceInfo {
	m := model.DeviceInfo{}
	m.OS_Version = common.VERSION
	err, portStr := MyService.Gateway().GetPort()
	if err != nil {
		m.Port = 80
	} else {
		port := gjson.Get(portStr, "data")
		if len(port.Raw) == 0 {
			m.Port = 80
		} else {
			p, err := strconv.Atoi(port.Raw)
			if err != nil {
				m.Port = 80
			} else {
				m.Port = p
			}
		}
	}
	allIpv4 := ip_helper.GetDeviceAllIPv4()
	ip := []string{}
	nets := MyService.System().GetNet(true)
	for _, n := range nets {
		if v, ok := allIpv4[n]; ok {
			{
				ip = append(ip, v)
			}
		}
	}

	m.LanIpv4 = ip
	h, err := host.Info() /*  */
	if err == nil {
		m.DeviceName = h.Hostname
	}
	mb := model.BaseInfo{}

	err = json.Unmarshal(file.ReadFullFile(config.AppInfo.DBPath+"/baseinfo.conf"), &mb)
	if err == nil {
		m.Hash = mb.Hash
	}

	osRelease, _ := file.ReadOSRelease()
	m.DeviceModel = osRelease["MODEL"]
	m.DeviceSN = osRelease["SN"]
	res := httper.Get("http://127.0.0.1:"+strconv.Itoa(m.Port)+"/v1/users/status", nil)
	init := gjson.Get(res, "data.initialized")
	m.Initialized, _ = strconv.ParseBool(init.Raw)

	return m
}

func (c *systemService) GenreateSystemEntry() {
	modelsPath := "/var/lib/casaos/www/modules"
	entryFileName := "entry.json"
	entryFilePath := filepath.Join(config.AppInfo.DBPath, "db", entryFileName)
	file.IsNotExistCreateFile(entryFilePath)

	dir, err := os.ReadDir(modelsPath)
	if err != nil {
		logger.Error("read dir error", zap.Error(err))
		return
	}
	json := "["
	for _, v := range dir {
		data, err := os.ReadFile(filepath.Join(modelsPath, v.Name(), entryFileName))
		if err != nil {
			logger.Error("read entry file error", zap.Error(err))
			continue
		}
		json += string(data) + ","
	}
	json = strings.TrimRight(json, ",")
	json += "]"
	err = os.WriteFile(entryFilePath, []byte(json), 0o666)
	if err != nil {
		logger.Error("write entry file error", zap.Error(err))
		return
	}
}

func (c *systemService) GetSystemEntry() string {
	modelsPath := "/var/lib/casaos/www/modules"
	entryFileName := "entry.json"
	dir, err := os.ReadDir(modelsPath)
	if err != nil {
		logger.Error("read dir error", zap.Error(err))
		return ""
	}
	json := "["
	for _, v := range dir {
		data, err := os.ReadFile(filepath.Join(modelsPath, v.Name(), entryFileName))
		if err != nil {
			logger.Error("read entry file error", zap.Error(err))
			continue
		}
		json += string(data) + ","
	}
	json = strings.TrimRight(json, ",")
	json += "]"
	if err != nil {
		logger.Error("write entry file error", zap.Error(err))
		return ""
	}
	return json
}

func (c *systemService) GetMacAddress() (string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	nets := MyService.System().GetNet(true)
	for _, v := range interfaces {
		for _, n := range nets {
			if v.Name == n {
				return v.HardwareAddr, nil
			}
		}
	}
	return "", errors.New("not found")
}

func (c *systemService) MkdirAll(path string) (int, error) {
	_, err := os.Stat(path)
	if err == nil {
		return common_err.DIR_ALREADY_EXISTS, nil
	} else {
		if os.IsNotExist(err) {
			os.MkdirAll(path, os.ModePerm)
			return common_err.SUCCESS, nil
		} else if strings.Contains(err.Error(), ": not a directory") {
			return common_err.FILE_OR_DIR_EXISTS, err
		}
	}
	return common_err.SERVICE_ERROR, err
}

func (c *systemService) RenameFile(oldF, newF string) (int, error) {
	_, err := os.Stat(newF)
	if err == nil {
		return common_err.DIR_ALREADY_EXISTS, nil
	} else {
		if os.IsNotExist(err) {
			err := os.Rename(oldF, newF)
			if err != nil {
				return common_err.SERVICE_ERROR, err
			}
			return common_err.SUCCESS, nil
		}
	}
	return common_err.SERVICE_ERROR, err
}

func (c *systemService) CreateFile(path string) (int, error) {
	_, err := os.Stat(path)
	if err == nil {
		return common_err.FILE_OR_DIR_EXISTS, nil
	} else {
		if os.IsNotExist(err) {
			file.CreateFile(path)
			return common_err.SUCCESS, nil
		}
	}
	return common_err.SERVICE_ERROR, err
}

func (c *systemService) GetDeviceTree() string {
	c.deviceTreeOnce.Do(func() {
		data, err := os.ReadFile("/proc/device-tree/model")
		if err != nil {
			return
		}
		c.deviceTree = strings.TrimSpace(strings.TrimRight(string(data), "\x00"))
	})
	return c.deviceTree
}

func (c *systemService) GetSysInfo() host.InfoStat {
	info, _ := host.Info()
	return *info
}

func (c *systemService) GetDiskInfo() *disk.UsageStat {
	path := "/"
	if runtime.GOOS == "windows" {
		path = "C:"
	}
	diskInfo, _ := disk.Usage(path)
	diskInfo.UsedPercent, _ = strconv.ParseFloat(fmt.Sprintf("%.1f", diskInfo.UsedPercent), 64)
	diskInfo.InodesUsedPercent, _ = strconv.ParseFloat(fmt.Sprintf("%.1f", diskInfo.InodesUsedPercent), 64)
	return diskInfo
}

func (c *systemService) GetNetState(name string) string {
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, "..") {
		return ""
	}
	data, err := os.ReadFile(filepath.Join("/sys/class/net", name, "operstate"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func (c *systemService) GetDirPathOne(path string) (m model.Path) {
	f, err := os.Stat(path)
	if err != nil {
		return
	}
	m.IsDir = f.IsDir()
	m.Name = f.Name()
	m.Path = path
	m.Size = f.Size()
	m.Date = f.ModTime()
	return
}

func (c *systemService) GetDirPath(path string) ([]model.Path, error) {
	if path == "/DATA" {
		sysType := runtime.GOOS
		if sysType == "windows" {
			path = "C:\\CasaOS\\DATA"
		}
		if sysType == "darwin" {
			path = "./CasaOS/DATA"
		}

	}

	ls, err := os.ReadDir(path)
	if err != nil {
		logger.Error("when read dir", zap.Error(err))
		return []model.Path{}, err
	}
	dirs := []model.Path{}
	if len(path) > 0 {
		for _, l := range ls {
			filePath := filepath.Join(path, l.Name())
			link, err := filepath.EvalSymlinks(filePath)
			if err != nil {
				link = filePath
			}
			tempFile, err := l.Info()
			if err != nil {
				logger.Error("when read dir", zap.Error(err))
				return []model.Path{}, err
			}
			temp := model.Path{Name: l.Name(), Path: filePath, IsDir: l.IsDir(), Date: tempFile.ModTime(), Size: tempFile.Size()}
			if filePath != link {
				file, _ := os.Stat(link)
				temp.IsDir = file.IsDir()
			}
			dirs = append(dirs, temp)
		}
	} else {
		dirs = append(dirs, model.Path{Name: "DATA", Path: "/DATA/", IsDir: true, Date: time.Now()})
	}
	return dirs, nil
}

func (c *systemService) GetCpuInfo() []cpu.InfoStat {
	c.cpuInfoOnce.Do(func() {
		info, _ := cpu.Info()
		c.cpuInfo = info
	})
	return c.cpuInfo
}

func (c *systemService) getCpuModel() string {
	c.cpuModelOnce.Do(func() {
		c.cpuModel = "arm"
		if info := c.GetCpuInfo(); len(info) > 0 {
			modelName := strings.ToLower(strings.TrimSpace(info[0].ModelName))
			if strings.Contains(modelName, "intel") {
				c.cpuModel = "intel"
			} else if strings.Contains(modelName, "amd") {
				c.cpuModel = "amd"
			}
		}
	})
	return c.cpuModel
}

func (c *systemService) GetMemInfo() map[string]interface{} {
	memInfo, _ := mem.VirtualMemory()
	memInfo.UsedPercent, _ = strconv.ParseFloat(fmt.Sprintf("%.1f", memInfo.UsedPercent), 64)
	memData := make(map[string]interface{})
	memData["total"] = memInfo.Total
	memData["available"] = memInfo.Available
	memData["used"] = memInfo.Used
	memData["free"] = memInfo.Free
	memData["usedPercent"] = memInfo.UsedPercent
	return memData
}

func (c *systemService) GetCpuPercent() float64 {
	percent, _ := cpu.Percent(0, false)
	value, _ := strconv.ParseFloat(fmt.Sprintf("%.1f", percent[0]), 64)
	return value
}

func (c *systemService) GetCpuCoreNum() int {
	c.cpuCoreOnce.Do(func() {
		count, _ := cpu.Counts(false)
		c.cpuCoreNum = count
	})
	return c.cpuCoreNum
}

func (c *systemService) GetNetInfo() []net.IOCountersStat {
	parts, _ := net.IOCounters(true)
	return parts
}

func (c *systemService) GetNet(physics bool) []string {
	virtualEntries, err := os.ReadDir("/sys/devices/virtual/net")
	if err != nil {
		return []string{}
	}
	if !physics {
		names := make([]string, 0, len(virtualEntries))
		for _, entry := range virtualEntries {
			names = append(names, entry.Name())
		}
		return names
	}

	virtualSet := make(map[string]struct{}, len(virtualEntries))
	for _, entry := range virtualEntries {
		virtualSet[entry.Name()] = struct{}{}
	}

	allEntries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return []string{}
	}
	names := make([]string, 0, len(allEntries))
	for _, entry := range allEntries {
		if _, isVirtual := virtualSet[entry.Name()]; !isVirtual {
			names = append(names, entry.Name())
		}
	}
	return names
}

func (s *systemService) UpdateSystemVersion(version string) {
	keyName := "casa_version"
	Cache.Delete(keyName)
	logPath := filepath.Join(config.AppInfo.LogPath, "upgrade.log")
	if file.Exists(logPath) {
		_ = os.Remove(logPath)
	}
	file.CreateFile(logPath)

	baseURL := strings.TrimSpace(config.ServerInfo.UpdateBaseUrl)
	if baseURL == "" {
		_ = os.WriteFile(logPath, []byte("ToastOS upgrade failed: UpdateBaseUrl is not configured in /etc/casaos/casaos.conf\n"), 0o644)
		return
	}

	const updaterBin = "/usr/bin/toast-updater"
	if !file.Exists(updaterBin) {
		_ = os.WriteFile(logPath, []byte("ToastOS upgrade failed: /usr/bin/toast-updater is not installed\n"), 0o644)
		return
	}

	args := []string{
		"--unit=toast-updater",
		"--collect",
		"--no-block",
		updaterBin,
		"apply",
		"--base-url", baseURL,
		"--log", logPath,
	}
	if v := strings.TrimSpace(version); v != "" {
		args = append(args, "--version", v)
	}
	if config.ServerInfo.UpdateInsecureLan {
		args = append(args, "--insecure-lan")
	}

	cmd := exec.Command("systemd-run", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := fmt.Sprintf("ToastOS upgrade failed: could not launch toast-updater: %v (%s)\n", err, strings.TrimSpace(string(out)))
		_ = os.WriteFile(logPath, []byte(msg), 0o644)
	}
}

func (s *systemService) UpdateAssist() {
	command.ExecResultStrArray("source " + config.AppInfo.ShellPath + "/assist.sh")
}

func (s *systemService) GetTimeZone() string {
	if target, err := os.Readlink("/etc/localtime"); err == nil {
		if idx := strings.Index(target, "zoneinfo/"); idx != -1 {
			return strings.TrimSpace(target[idx+len("zoneinfo/"):])
		}
	}
	if data, err := os.ReadFile("/etc/timezone"); err == nil {
		return strings.TrimSpace(string(data))
	}
	return ""
}

func charsToString(arr []int8) string {
	b := make([]byte, 0, len(arr))
	for _, v := range arr {
		if v == 0 {
			break
		}
		b = append(b, byte(v))
	}
	return string(b)
}

func readSysVersionLine() string {
	for _, p := range []string{"/etc/redhat-release", "/etc/issue"} {
		if data, err := os.ReadFile(p); err == nil {
			if s := strings.TrimSpace(string(data)); s != "" {
				return s
			}
		}
	}
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
			}
		}
	}
	return ""
}

func (s *systemService) GetSystemConfigDebug() []string {
	sysVersion := readSysVersionLine()

	var memMB uint64
	if vm, err := mem.VirtualMemory(); err == nil {
		memMB = vm.Total / (1024 * 1024)
	}

	var uts syscall.Utsname
	sysInfo := runtime.GOOS + " " + runtime.GOARCH
	if err := syscall.Uname(&uts); err == nil {
		sysInfo = strings.TrimSpace(fmt.Sprintf(
			"%s %s %s %s %s",
			charsToString(uts.Sysname[:]),
			charsToString(uts.Nodename[:]),
			charsToString(uts.Release[:]),
			charsToString(uts.Version[:]),
			charsToString(uts.Machine[:]),
		))
	}

	return []string{
		sysVersion,
		fmt.Sprintf("Bit:%d Mem:%dM Core:%d", strconv.IntSize, memMB, runtime.NumCPU()),
		sysInfo,
	}
}

func (s *systemService) UpAppOrderFile(str, id string) {
	file.WriteToPath([]byte(str), config.AppInfo.DBPath+"/"+id, "app_order.json")
}

func (s *systemService) GetAppOrderFile(id string) []byte {
	return file.ReadFullFile(config.AppInfo.UserDataPath + "/" + id + "/app_order.json")
}

func (s *systemService) UpSystemPort(port string) {
	if len(port) > 0 && port != config.ServerInfo.HttpPort {
		config.Cfg.Section("server").Key("HttpPort").SetValue(port)
		config.ServerInfo.HttpPort = port
	}
	config.Cfg.SaveTo(config.SystemConfigInfo.ConfigPath)
}

func (s *systemService) GetCasaOSLogs(lineNumber int) string {
	file, err := os.Open(filepath.Join(config.AppInfo.LogPath, fmt.Sprintf("%s.%s",
		config.AppInfo.LogSaveName,
		config.AppInfo.LogFileExt,
	)))
	if err != nil {
		return err.Error()
	}
	defer file.Close()
	content, err := io.ReadAll(file)
	if err != nil {
		return err.Error()
	}

	return string(content)
}

func GetDeviceAllIP() []string {
	var address []string
	addrs, err := net2.InterfaceAddrs()
	if err != nil {
		return address
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net2.IPNet); ok && !ipNet.IP.IsLoopback() {
			if ipNet.IP.To16() != nil {
				address = append(address, ipNet.IP.String())
			}
		}
	}
	return address
}

// find thermal_zone of cpu.
// assertions:
//   - thermal_zone "type" and "temp" are required fields
//     (https://www.kernel.org/doc/Documentation/ABI/testing/sysfs-class-thermal)
func GetCPUThermalZone() string {
	keyName := "cpu_thermal_zone"

	var path string
	if result, ok := Cache.Get(keyName); ok {
		path, ok = result.(string)
		if ok {
			return path
		}
	}

	var name string
	cpu_types := []string{"x86_pkg_temp", "cpu", "CPU", "soc"}
	stub := "/sys/devices/virtual/thermal/thermal_zone"
	for i := 0; i < 100; i++ {
		path = stub + strconv.Itoa(i)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			name = strings.TrimSuffix(string(file.ReadFullFile(path+"/type")), "\n")
			for _, s := range cpu_types {
				if strings.HasPrefix(name, s) {
					//logger.Info(fmt.Sprintf("CPU thermal zone found: %s, path: %s.", name, path))
					Cache.SetDefault(keyName, path)
					return path
				}
			}
		} else {
			if len(name) > 0 { // proves at least one zone
				path = stub + "0"
			} else {
				path = ""
			}
			break
		}
	}

	Cache.SetDefault(keyName, path)
	return path
}

func (s *systemService) GetCPUTemperature() int {
	outPut := ""
	path := GetCPUThermalZone()
	if len(path) > 0 {
		outPut = string(file.ReadFullFile(path + "/temp"))
	} else {
		outPut = string(file.ReadFullFile("/sys/class/hwmon/hwmon0/temp1_input"))
		if len(outPut) == 0 {
			outPut = "0"
		}
	}

	celsius, _ := strconv.Atoi(strings.TrimSpace(outPut))

	if celsius > 1000 {
		celsius = celsius / 1000
	}
	return celsius
}

func (s *systemService) GetCPUPower() map[string]string {
	data := make(map[string]string, 2)
	data["timestamp"] = strconv.FormatInt(time.Now().Unix(), 10)
	if file.Exists("/sys/class/powercap/intel-rapl/intel-rapl:0/energy_uj") {
		data["value"] = strings.TrimSpace(string(file.ReadFullFile("/sys/class/powercap/intel-rapl/intel-rapl:0/energy_uj")))
	} else {
		data["value"] = "0"
	}
	return data
}

func (s *systemService) SystemReboot() error {
	arg := []string{"6"}
	cmd := exec2.Command("init", arg...)
	_, err := cmd.CombinedOutput()
	if err != nil {
		return err
	}
	return nil
}

func (s *systemService) SystemShutdown() error {
	arg := []string{"0"}
	cmd := exec2.Command("init", arg...)
	_, err := cmd.CombinedOutput()
	if err != nil {
		return err
	}
	return nil
}

func inspectPort53Listeners() (systemdResolve bool, otherProcess bool) {
	inodes := make(map[string]struct{})
	files := []struct {
		path  string
		isTCP bool
	}{
		{"/proc/net/tcp", true},
		{"/proc/net/tcp6", true},
		{"/proc/net/udp", false},
		{"/proc/net/udp6", false},
	}

	for _, f := range files {
		data, err := os.ReadFile(f.path)
		if err != nil {
			continue
		}
		lines := strings.Split(string(data), "\n")
		for i := 1; i < len(lines); i++ {
			fields := strings.Fields(lines[i])
			if len(fields) < 10 {
				continue
			}
			localAddr := fields[1]
			state := fields[3]
			inode := fields[9]
			colon := strings.LastIndex(localAddr, ":")
			if colon < 0 || !strings.EqualFold(localAddr[colon+1:], "0035") {
				continue
			}
			if f.isTCP && state != "0A" {
				continue
			}
			if !f.isTCP && state != "07" {
				continue
			}
			if inode != "" && inode != "0" {
				inodes[inode] = struct{}{}
			}
		}
	}

	if len(inodes) == 0 {
		return false, false
	}

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false, true
	}

	matched := make(map[string]struct{}, len(inodes))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		fdDir := filepath.Join("/proc", name, "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		var procMatched bool
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
				continue
			}
			inode := link[len("socket:[") : len(link)-1]
			if _, ok := inodes[inode]; ok {
				matched[inode] = struct{}{}
				procMatched = true
			}
		}
		if procMatched {
			commBytes, err := os.ReadFile(filepath.Join("/proc", name, "comm"))
			comm := strings.TrimSpace(string(commBytes))
			if err == nil && comm == "systemd-resolve" {
				systemdResolve = true
			} else {
				otherProcess = true
			}
		}
	}

	if len(matched) < len(inodes) && !systemdResolve {
		otherProcess = true
	}
	return systemdResolve, otherProcess
}

func isPort53UsedByContainer() bool {
	_, other := inspectPort53Listeners()
	return other
}

func (s *systemService) GetHostNetworkFeatures() model.HostNetworkFeatures {
	res := model.HostNetworkFeatures{}

	systemdResolve, other := inspectPort53Listeners()
	res.Port53Free = !systemdResolve
	res.Port53InUseByContainer = other

	if data, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err == nil {
		res.IPForward = strings.TrimSpace(string(data)) == "1"
	}
	if data, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control"); err == nil {
		res.BBREnabled = strings.TrimSpace(string(data)) == "bbr"
	}

	return res
}

func setPort53State(free bool) error {
	const (
		dropinDir  = "/etc/systemd/resolved.conf.d"
		dropinFile = "/etc/systemd/resolved.conf.d/netbee-dns.conf"
	)

	if free {
		if err := os.MkdirAll(dropinDir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dropinFile, []byte("[Resolve]\nDNSStubListener=no\n"), 0o644); err != nil {
			return err
		}
		if _, err := os.Lstat("/etc/resolv.conf"); err == nil {
			_ = os.Remove("/etc/resolv.conf")
			if err := os.Symlink("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"); err != nil {
				return err
			}
		}
	} else {
		if err := os.Remove(dropinFile); err != nil && !os.IsNotExist(err) {
			return err
		}
		if _, err := os.Stat("/run/systemd/resolve/stub-resolv.conf"); err == nil {
			_ = os.Remove("/etc/resolv.conf")
			if err := os.Symlink("/run/systemd/resolve/stub-resolv.conf", "/etc/resolv.conf"); err != nil {
				return err
			}
		}
	}

	if out, err := exec.Command("systemctl", "restart", "systemd-resolved").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl restart systemd-resolved failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func setIPForwardState(enable bool) error {
	const sysctlFile = "/etc/sysctl.d/99-netbee-network.conf"

	if enable {
		if err := os.MkdirAll("/etc/sysctl.d", 0o755); err != nil {
			return err
		}
		content := "net.ipv4.ip_forward = 1\nnet.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n"
		if err := os.WriteFile(sysctlFile, []byte(content), 0o644); err != nil {
			return err
		}
		_ = exec.Command("sysctl", "-w", "net.ipv4.ip_forward=1").Run()
		_ = exec.Command("sysctl", "-w", "net.core.default_qdisc=fq").Run()
		_ = exec.Command("sysctl", "-w", "net.ipv4.tcp_congestion_control=bbr").Run()
		return nil
	}

	if err := os.Remove(sysctlFile); err != nil && !os.IsNotExist(err) {
		return err
	}
	_ = exec.Command("sysctl", "-w", "net.ipv4.ip_forward=0").Run()
	return nil
}

func (s *systemService) UpdateHostNetworkFeatures(req model.UpdateHostNetworkFeaturesReq) (model.HostNetworkFeatures, int, error) {
	if req.Port53Free != nil {
		if !*req.Port53Free && isPort53UsedByContainer() {
			return s.GetHostNetworkFeatures(), 409, errors.New("cannot restore systemd-resolved DNS stub: port 53 is currently occupied by an active container or service")
		}
		if err := setPort53State(*req.Port53Free); err != nil {
			return s.GetHostNetworkFeatures(), 500, err
		}
	}

	if req.IPForward != nil {
		if err := setIPForwardState(*req.IPForward); err != nil {
			return s.GetHostNetworkFeatures(), 500, err
		}
	}

	return s.GetHostNetworkFeatures(), 200, nil
}

func (s *systemService) GetNetInterfacesConfig() ([]model.NetInterfaceConfig, error) {
	return nmGetNetInterfacesConfig(s.GetNet(true))
}

func (s *systemService) UpdateNetInterfaceConfig(req model.UpdateNetInterfaceConfigReq) (model.NetInterfaceConfig, error) {
	return nmUpdateNetInterfaceConfig(req, s.GetNet(true))
}

func (s *systemService) GetSystemRoutes() ([]model.SystemRoute, error) {
	return nmGetSystemRoutes(s.GetNet(true))
}

func (s *systemService) AddSystemRoute(req model.RouteReq) ([]model.SystemRoute, error) {
	return nmAddSystemRoute(req, s.GetNet(true))
}

func (s *systemService) UpdateSystemRoute(req model.UpdateRouteReq) ([]model.SystemRoute, error) {
	return nmUpdateSystemRoute(req, s.GetNet(true))
}

func (s *systemService) DeleteSystemRoute(req model.RouteReq) ([]model.SystemRoute, error) {
	return nmDeleteSystemRoute(req, s.GetNet(true))
}

func (s *systemService) GetSystemVlans() ([]model.VlanConfig, error) {
	return nmGetVlans()
}

func (s *systemService) CreateSystemVlan(req model.CreateVlanReq) ([]model.VlanConfig, error) {
	return nmCreateVlan(req, s.GetNet(true))
}

func (s *systemService) UpdateSystemVlan(name string, req model.UpdateVlanReq) ([]model.VlanConfig, error) {
	return nmUpdateVlan(name, req)
}

func (s *systemService) DeleteSystemVlan(name string) ([]model.VlanConfig, error) {
	return nmDeleteVlan(name)
}

func NewSystemService() SystemService {
	return &systemService{}
}
