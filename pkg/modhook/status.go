package modhook

import (
	"errors"
	"io/fs"

	"github.com/cilium/ebpf"
)

type Status struct {
	Function string
	Expected HookType
	InUse    HookType
}

func ReadStatus(modulePath, name string, modules []Module) ([]Status, error) {
	active, err := activeHooks(name + configMapSuffix)
	if err != nil {
		active = nil
	}

	var result []Status
	for _, m := range modules {
		state, merr := readModule(modulePath, m.Name)
		if errors.Is(merr, fs.ErrNotExist) {
			continue
		}
		if merr != nil {
			return nil, merr
		}

		expected, eerr := expectedHooks(m, state.builtIn)
		if eerr != nil {
			return nil, eerr
		}

		for i, h := range m.Handlers {
			status := Status{Function: h.Ioctl, Expected: expected[i]}
			if active != nil {
				status.InUse = HookType(active[h.Index])
			}
			result = append(result, status)
		}
	}

	return result, nil
}

func expectedHooks(m Module, builtIn bool) ([]HookType, error) {
	if hasBTF(m.Name, builtIn) {
		exists, err := btfSymbols(m.Name, builtIn)
		if err != nil {
			return nil, err
		}
		if _, missing := availableHandlers(m, exists); len(missing) == 0 {
			return repeatHook(HookFentry, len(m.Handlers)), nil
		}
	}

	exists, err := kernelSymbols(m.Name, builtIn)
	if err != nil {
		return nil, err
	}

	hooks := repeatHook(HookNone, len(m.Handlers))
	for i, h := range m.Handlers {
		if exists(h.Ioctl) {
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

func activeHooks(configMap string) ([]uint32, error) {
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

		settings, err := readSettings(id, configMap)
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

func readSettings(id ebpf.MapID, configMap string) (*Settings, error) {
	m, err := ebpf.NewMapFromID(id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = m.Close() }()

	info, err := m.Info()
	if err != nil || info.Name != configMap {
		return nil, err
	}

	var settings Settings
	if err = m.Lookup(uint32(0), &settings); err != nil {
		return nil, err
	}

	return &settings, nil
}
