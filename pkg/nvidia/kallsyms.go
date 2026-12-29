package nvidia

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

const kallsymsPath = "/proc/kallsyms"

func moduleSymbols(name string) (func(symbol string) bool, error) {
	file, err := os.Open(kallsymsPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read symbols of module %s: %w", name, err)
	}
	defer func() { _ = file.Close() }()

	symbols, err := parseSymbols(file, name)
	if err != nil {
		return nil, fmt.Errorf("failed to read symbols of module %s: %w", name, err)
	}

	return func(symbol string) bool {
		_, ok := symbols[symbol]
		return ok
	}, nil
}

func parseSymbols(r io.Reader, module string) (map[string]struct{}, error) {
	symbols := make(map[string]struct{})
	suffix := "[" + module + "]"

	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		if !strings.HasSuffix(scanner.Text(), suffix) {
			continue
		}

		fields := strings.Fields(scanner.Text())
		if len(fields) == 4 && strings.EqualFold(fields[1], "t") {
			symbols[fields[2]] = struct{}{}
		}
	}

	return symbols, scanner.Err()
}
