//
// Created by Javid Rzayev on 12.08.26.
//

package config

import (
	"math"
	"os"
	"strconv"
	"strings"
	"time"
)

const maxDurationSeconds = math.MaxInt64 / int64(time.Second)

var Version = "0.0.1"

type Config struct {
	Host            string
	Port            int
	DriPath         string
	AccelPath       string
	SysfsDriPath    string
	SysfsAccelPath  string
	SysfsVfioPath   string
	SysfsIommuPath  string
	SysfsPciPath    string
	SysfsKfdPath    string
	SysfsModulePath string
	ProcNvidiaPath  string
	ProcDevicesPath string
	VfioPciIDs      []string
	CgroupRootPath  string
	CriSocketPath   string
	Interval        time.Duration
	Debug           bool
	AppVersion      string
	ShutdownTimeout time.Duration
	CriTimeout      time.Duration
	CacheTTL        time.Duration
	QueueSize       int
	SysfsNodePath   string
	SchedExt        bool
	SchedHintTTL    time.Duration
	Mode            string

	LSM                string
	LSMAllowNamespaces []string
	LSMDenyNamespaces  []string
}

func Load() Config {
	cfg := Config{
		Host:            getEnv("KUBENPU_HOST", "0.0.0.0"),
		Port:            getEnvInt("KUBENPU_PORT", 8080),
		DriPath:         getEnv("KUBENPU_DRI_PATH", "/dev/dri"),
		AccelPath:       getEnv("KUBENPU_ACCEL_PATH", "/dev/accel"),
		SysfsDriPath:    getEnv("KUBENPU_SYSFS_DRI_PATH", "/sys/class/drm"),
		SysfsAccelPath:  getEnv("KUBENPU_SYSFS_ACCEL_PATH", "/sys/class/accel"),
		SysfsVfioPath:   getEnv("KUBENPU_SYSFS_VFIO_PATH", "/sys/class/vfio"),
		SysfsIommuPath:  getEnv("KUBENPU_SYSFS_IOMMU_PATH", "/sys/kernel/iommu_groups"),
		SysfsPciPath:    getEnv("KUBENPU_SYSFS_PCI_PATH", "/sys/bus/pci/devices"),
		SysfsKfdPath:    getEnv("KUBENPU_SYSFS_KFD_PATH", "/sys/class/kfd/kfd"),
		SysfsModulePath: getEnv("KUBENPU_SYSFS_MODULE_PATH", "/sys/module"),
		ProcNvidiaPath:  getEnv("KUBENPU_PROC_NVIDIA_PATH", "/proc/driver/nvidia"),
		ProcDevicesPath: getEnv("KUBENPU_PROC_DEVICES_PATH", "/proc/devices"),
		VfioPciIDs:      getEnvList("KUBENPU_VFIO_PCI_IDS"),
		CgroupRootPath:  getEnv("KUBENPU_CGROUP_ROOT_PATH", "/sys/fs/cgroup"),
		CriSocketPath:   getEnv("KUBENPU_CRI_SOCKET_PATH", "/run/k3s/containerd/containerd.sock"),
		Interval:        getEnvTimeDuration("KUBENPU_INTERVAL", 5*time.Second),
		Debug:           getEnvInt("KUBENPU_DEBUG", 0) != 0,
		AppVersion:      getEnv("KUBENPU_APP_VERSION", Version),
		ShutdownTimeout: getEnvTimeDuration("KUBENPU_SHUTDOWN_TIMEOUT", 5*time.Second),
		CriTimeout:      getEnvTimeDuration("KUBENPU_CRI_TIMEOUT", 5*time.Second),
		CacheTTL:        getEnvTimeDuration("KUBENPU_CACHE_TTL", 60*time.Second),
		QueueSize:       getEnvInt("KUBENPU_QUEUE_SIZE", 4096),
		SysfsNodePath:   getEnv("KUBENPU_SYSFS_NODE_PATH", "/sys/devices/system/node"),
		SchedExt:        getEnvInt("KUBENPU_SCHED_EXT", 0) != 0,
		SchedHintTTL:    getEnvTimeDuration("KUBENPU_SCHED_HINT_TTL", 30*time.Second),
		Mode:            getEnv("KUBENPU_MODE", "k8s"),

		LSM:                getEnv("KUBENPU_LSM", "off"),
		LSMAllowNamespaces: getEnvList("KUBENPU_LSM_ALLOW_NAMESPACES"),
		LSMDenyNamespaces:  getEnvList("KUBENPU_LSM_DENY_NAMESPACES"),
	}
	return cfg
}

func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return fallback
}

func getEnvList(key string) []string {
	var values []string

	for _, value := range strings.Split(os.Getenv(key), ",") {
		if value = strings.TrimSpace(value); value != "" {
			values = append(values, value)
		}
	}

	return values
}

func getEnvInt(key string, fallback int) int {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return fallback
	}

	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fallback
	}
	if key == "KUBENPU_PORT" && n > 65535 {
		return fallback
	}

	return n
}

func getEnvTimeDuration(key string, fallback time.Duration) time.Duration {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return fallback
	}

	seconds, err := strconv.ParseInt(v, 10, 64)
	if err != nil || seconds <= 0 || seconds > maxDurationSeconds {
		return fallback
	}

	return time.Duration(seconds) * time.Second
}
