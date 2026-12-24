package main

import (
	"bufio"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type Metrics struct {
	Hostname      string  `json:"hostname"`
	OS            string  `json:"os"`
	IP            string  `json:"ip"`
	UptimeSeconds int64   `json:"uptimeSeconds"`
	Load1         float64 `json:"load1"`
	Load5         float64 `json:"load5"`
	Load15        float64 `json:"load15"`
	CPUCount      int     `json:"cpuCount"`
	CPUPercent    float64 `json:"cpuPercent"`
	MemTotalMB    int64   `json:"memTotalMB"`
	MemUsedMB     int64   `json:"memUsedMB"`
	MemPercent    float64 `json:"memPercent"`
	DiskTotalGB   float64 `json:"diskTotalGB"`
	DiskUsedGB    float64 `json:"diskUsedGB"`
	DiskPercent   float64 `json:"diskPercent"`
	GoVersion     string  `json:"goVersion"`
	PanelVersion  string  `json:"panelVersion"`
}

func readMetrics(diskPath string) Metrics {
	m := Metrics{CPUCount: runtime.NumCPU(), GoVersion: runtime.Version(), PanelVersion: version}
	m.Hostname, _ = os.Hostname()
	m.OS = osPrettyName()
	m.IP = primaryIPv4()
	m.UptimeSeconds = uptimeSeconds()
	m.Load1, m.Load5, m.Load15 = loadAvg()
	m.CPUPercent = cpuPercentSample()
	m.MemTotalMB, m.MemUsedMB = memoryMB()
	if m.MemTotalMB > 0 {
		m.MemPercent = round1(float64(m.MemUsedMB) / float64(m.MemTotalMB) * 100)
	}
	m.DiskTotalGB, m.DiskUsedGB = diskGB(diskPath)
	if m.DiskTotalGB > 0 {
		m.DiskPercent = round1(m.DiskUsedGB / m.DiskTotalGB * 100)
	}
	return m
}

func round1(f float64) float64 { return float64(int(f*10+0.5)) / 10 }

func osPrettyName() string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	return runtime.GOOS
}

func primaryIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				if ip4 := ipnet.IP.To4(); ip4 != nil {
					return ip4.String()
				}
			}
		}
	}
	return ""
}

func uptimeSeconds() int64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	f, _ := strconv.ParseFloat(fields[0], 64)
	return int64(f)
}

func loadAvg() (float64, float64, float64) {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 3 {
		return 0, 0, 0
	}
	a, _ := strconv.ParseFloat(fields[0], 64)
	b, _ := strconv.ParseFloat(fields[1], 64)
	c, _ := strconv.ParseFloat(fields[2], 64)
	return a, b, c
}

func cpuTimes() (idle, total uint64, ok bool) {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "cpu ") {
			fields := strings.Fields(line)[1:]
			for i, f := range fields {
				v, _ := strconv.ParseUint(f, 10, 64)
				total += v
				if i == 3 || i == 4 { // idle + iowait
					idle += v
				}
			}
			return idle, total, true
		}
	}
	return 0, 0, false
}

func cpuPercentSample() float64 {
	idle1, total1, ok1 := cpuTimes()
	if !ok1 {
		return 0
	}
	time.Sleep(120 * time.Millisecond)
	idle2, total2, ok2 := cpuTimes()
	if !ok2 || total2 <= total1 {
		return 0
	}
	used := float64((total2-total1)-(idle2-idle1)) / float64(total2-total1) * 100
	if used < 0 {
		used = 0
	}
	return round1(used)
}

func memoryMB() (totalMB, usedMB int64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	var totalKB, availableKB int64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		v, _ := strconv.ParseInt(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			totalKB = v
		case "MemAvailable:":
			availableKB = v
		}
	}
	if totalKB == 0 {
		return 0, 0
	}
	return totalKB / 1024, (totalKB - availableKB) / 1024
}

func diskGB(path string) (totalGB, usedGB float64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0
	}
	bs := float64(st.Bsize)
	total := float64(st.Blocks) * bs
	free := float64(st.Bavail) * bs
	const gb = 1024 * 1024 * 1024
	return round1(total / gb), round1((total - free) / gb)
}
