package nvidia

import (
	"errors"
	"io/fs"

	"github.com/cilium/ebpf"
)

const configMapName = "nvidia_config"

type Status struct {
	Function string
	Expected HookType
	InUse    HookType
}

func ReadStatus(modulePath string) ([]Status, error) {
	active, err := activeHooks()
	if err != nil {
		active = nil
	}

	var result []Status
	for _, m := range modules {
		if _, merr := readModule(modulePath, m.name); merr != nil {
			if errors.Is(merr, fs.ErrNotExist) {
				continue
			}
			return nil, merr
		}

		expected, eerr := expectedHooks(m)
		if eerr != nil {
			return nil, eerr
		}

		for i, h := range m.handlers {
			status := Status{Function: h.ioctl, Expected: expected[i]}
			if active != nil {
				status.InUse = HookType(active[h.index])
			}
			result = append(result, status)
		}
	}

	return result, nil
}

func expectedHooks(m module) ([]HookType, error) {
	if hasModuleBTF(m.name) {
		exists, err := moduleBTFSymbols(m.name)
		if err != nil {
			return nil, err
		}
		if _, missing := availableHandlers(m, exists); len(missing) == 0 {
			return repeatHook(HookFentry, len(m.handlers)), nil
		}
	}

	exists, err := moduleSymbols(m.name)
	if err != nil {
		return nil, err
	}

	hooks := repeatHook(HookNone, len(m.handlers))
	for i, h := range m.handlers {
		if exists(h.ioctl) {
			hooks[i] = HookKprobe
		}
	}

	return hooks, nil
}

func repeatHook(hookType HookType, count int) []HookType {
	hooks := make([]HookType, count)
	for i := range hooks {
		hooks[i] = hookType
	}

	return hooks
}

func activeHooks() ([]uint32, error) {
	var active []uint32

	for id := ebpf.MapID(0); ; {
		next, err := ebpf.MapGetNextID(id)
		if errors.Is(err, fs.ErrNotExist) {
			return active, nil
		}
		if err != nil {
			return nil, err
		}
		id = next

		settings, err := readSettings(id)
		if err != nil || settings == nil {
			continue
		}

		active = mergeHooks(active, settings.Hooks[:])
	}
}

func mergeHooks(active, hooks []uint32) []uint32 {
	if active == nil {
		return hooks
	}

	for i, hook := range hooks {
		if active[i] == uint32(HookNone) || hook == uint32(HookFentry) {
			active[i] = hook
		}
	}

	return active
}

func readSettings(id ebpf.MapID) (*bpfNvidiaSettings, error) {
	m, err := ebpf.NewMapFromID(id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = m.Close() }()

	info, err := m.Info()
	if err != nil || info.Name != configMapName {
		return nil, err
	}

	var settings bpfNvidiaSettings
	if err = m.Lookup(uint32(0), &settings); err != nil {
		return nil, err
	}

	return &settings, nil
}
