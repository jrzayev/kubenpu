package testagent

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

const ReadyMessage = "ready"

type Child struct {
	cmd *exec.Cmd
}

func StartChild(files []*os.File, args ...string) (*Child, error) {
	path, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("find own binary: %w", err)
	}

	return startChild(path, files, args)
}

func startChild(path string, files []*os.File, args []string) (*Child, error) {
	c := &Child{cmd: exec.Command(path)}
	c.cmd.Args = append(c.cmd.Args, args...)
	c.cmd.Stderr = os.Stderr
	c.cmd.ExtraFiles = files

	output, err := c.cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("start process: %w", err)
	}
	if err = c.cmd.Start(); err != nil {
		return nil, fmt.Errorf("start process: %w", err)
	}

	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, errors.Join(fmt.Errorf("read process output: %w", err), c.Stop(syscall.SIGKILL))
	}
	if !strings.HasPrefix(line, ReadyMessage) {
		return nil, errors.Join(fmt.Errorf("process is not ready: %q", line), c.Stop(syscall.SIGKILL))
	}

	return c, nil
}

func (c *Child) Stop(sig syscall.Signal) error {
	if err := c.cmd.Process.Signal(sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("stop process: %w", err)
	}

	var exitErr *exec.ExitError
	if err := c.cmd.Wait(); err != nil && !errors.As(err, &exitErr) {
		return fmt.Errorf("wait for process: %w", err)
	}

	return nil
}
