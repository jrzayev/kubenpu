package config

import (
	"slices"
	"testing"
	"time"
)

func TestGetEnvTimeDuration(t *testing.T) {
	const key = "KUBENPU_TEST_DURATION"
	const fallback = 5 * time.Second

	cases := []struct {
		name  string
		value string
		want  time.Duration
	}{
		{name: "valid", value: "10", want: 10 * time.Second},
		{name: "largest valid", value: "9223372036", want: 9223372036 * time.Second},
		{name: "empty", value: "", want: fallback},
		{name: "zero", value: "0", want: fallback},
		{name: "negative", value: "-5", want: fallback},
		{name: "not a number", value: "5s", want: fallback},
		{name: "overflow", value: "9223372037", want: fallback},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(key, tc.value)

			if got := getEnvTimeDuration(key, fallback); got != tc.want {
				t.Errorf("getEnvTimeDuration(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}

	t.Run("unset", func(t *testing.T) {
		if got := getEnvTimeDuration("KUBENPU_TEST_DURATION_UNSET", fallback); got != fallback {
			t.Errorf("getEnvTimeDuration() = %v, want %v", got, fallback)
		}
	})
}

func TestLoadVfio(t *testing.T) {
	for _, key := range []string{"KUBENPU_VFIO_PCI_IDS", "KUBENPU_SYSFS_VFIO_PATH", "KUBENPU_SYSFS_IOMMU_PATH"} {
		t.Setenv(key, "")
	}

	cfg := Load()
	if cfg.VfioPciIDs != nil || cfg.SysfsVfioPath != "/sys/class/vfio" || cfg.SysfsIommuPath != "/sys/kernel/iommu_groups" {
		t.Errorf("Load() VFIO = %v, %q, %q, want the defaults", cfg.VfioPciIDs, cfg.SysfsVfioPath, cfg.SysfsIommuPath)
	}

	t.Setenv("KUBENPU_VFIO_PCI_IDS", " 8086:5917, ,10DE:20b0,")
	t.Setenv("KUBENPU_SYSFS_VFIO_PATH", "/host/vfio")
	t.Setenv("KUBENPU_SYSFS_IOMMU_PATH", "/host/iommu_groups")

	cfg = Load()
	if want := []string{"8086:5917", "10DE:20b0"}; !slices.Equal(cfg.VfioPciIDs, want) {
		t.Errorf("Load() VfioPciIDs = %v, want %v", cfg.VfioPciIDs, want)
	}
	if cfg.SysfsVfioPath != "/host/vfio" || cfg.SysfsIommuPath != "/host/iommu_groups" {
		t.Errorf("Load() VFIO paths = %q, %q", cfg.SysfsVfioPath, cfg.SysfsIommuPath)
	}
}

func TestLoadDriverPaths(t *testing.T) {
	paths := map[string]struct {
		fallback string
		get      func(cfg Config) string
	}{
		"KUBENPU_SYSFS_PCI_PATH":    {"/sys/bus/pci/devices", func(cfg Config) string { return cfg.SysfsPciPath }},
		"KUBENPU_SYSFS_KFD_PATH":    {"/sys/class/kfd/kfd", func(cfg Config) string { return cfg.SysfsKfdPath }},
		"KUBENPU_SYSFS_MODULE_PATH": {"/sys/module", func(cfg Config) string { return cfg.SysfsModulePath }},
		"KUBENPU_PROC_NVIDIA_PATH":  {"/proc/driver/nvidia", func(cfg Config) string { return cfg.ProcNvidiaPath }},
		"KUBENPU_PROC_DEVICES_PATH": {"/proc/devices", func(cfg Config) string { return cfg.ProcDevicesPath }},
	}

	for key, path := range paths {
		t.Setenv(key, "")
		if got := path.get(Load()); got != path.fallback {
			t.Errorf("%s not set: path = %q, want %q", key, got, path.fallback)
		}

		t.Setenv(key, "/host/path")
		if got := path.get(Load()); got != "/host/path" {
			t.Errorf("%s set: path = %q, want /host/path", key, got)
		}
	}
}

func TestLoadLSM(t *testing.T) {
	for _, key := range []string{"KUBENPU_LSM", "KUBENPU_LSM_ALLOW_NAMESPACES", "KUBENPU_LSM_DENY_NAMESPACES"} {
		t.Setenv(key, "")
	}

	cfg := Load()
	if cfg.LSM != "off" || cfg.LSMAllowNamespaces != nil || cfg.LSMDenyNamespaces != nil {
		t.Errorf("Load() LSM = %q, %v, %v, want off without lists",
			cfg.LSM, cfg.LSMAllowNamespaces, cfg.LSMDenyNamespaces)
	}

	t.Setenv("KUBENPU_LSM", "enforce")
	t.Setenv("KUBENPU_LSM_ALLOW_NAMESPACES", " team-a, ,team-b,")
	t.Setenv("KUBENPU_LSM_DENY_NAMESPACES", " , ")

	cfg = Load()
	if cfg.LSM != "enforce" {
		t.Errorf("Load() LSM = %q, want enforce", cfg.LSM)
	}
	if want := []string{"team-a", "team-b"}; !slices.Equal(cfg.LSMAllowNamespaces, want) {
		t.Errorf("Load() LSMAllowNamespaces = %v, want %v", cfg.LSMAllowNamespaces, want)
	}
	if len(cfg.LSMDenyNamespaces) != 0 {
		t.Errorf("Load() LSMDenyNamespaces = %v, want empty", cfg.LSMDenyNamespaces)
	}
}

func TestVersion(t *testing.T) {
	t.Setenv("KUBENPU_APP_VERSION", "")
	if got := Load().AppVersion; got != Version {
		t.Errorf("AppVersion = %q, want %q", got, Version)
	}

	t.Setenv("KUBENPU_APP_VERSION", "1.2.3")
	if got := Load().AppVersion; got != "1.2.3" {
		t.Errorf("AppVersion = %q, want %q", got, "1.2.3")
	}
}
