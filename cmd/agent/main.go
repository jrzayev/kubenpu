//
// Created by Javid Rzayev on 10.08.26.
//

package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/jrzayev/kubenpu/pkg/config"
	_ "github.com/jrzayev/kubenpu/pkg/hw/amdgpu"
	_ "github.com/jrzayev/kubenpu/pkg/hw/amdxdna"
	_ "github.com/jrzayev/kubenpu/pkg/hw/habanalabs"
	_ "github.com/jrzayev/kubenpu/pkg/hw/i915"
	_ "github.com/jrzayev/kubenpu/pkg/hw/ivpu"
	_ "github.com/jrzayev/kubenpu/pkg/hw/nvidia"
	_ "github.com/jrzayev/kubenpu/pkg/hw/qaic"
	_ "github.com/jrzayev/kubenpu/pkg/hw/tpu"
	_ "github.com/jrzayev/kubenpu/pkg/hw/vfio"
	_ "github.com/jrzayev/kubenpu/pkg/hw/xe"
)

const (
	modeK8s  = "k8s"
	modeHost = "host"
)

func main() {
	appConfig := config.Load()

	mode := flag.String("mode", appConfig.Mode, "agent execution mode: k8s or host")
	version := flag.Bool("version", false, "print version information")
	debug := flag.Bool("debug", appConfig.Debug, "enable debug logging")
	flag.Parse()

	if *mode != modeK8s && *mode != modeHost {
		exit(fmt.Errorf("unknown mode %q, want k8s or host", *mode))
	}

	if *mode == modeHost {
		fmt.Println("Host mode enabled")
	}

	if *version {
		fmt.Println("Version: ", appConfig.AppVersion)
		return
	}

	a, err := newAgent(appConfig, *mode, *debug)
	if err != nil {
		exit(err)
	}

	if *debug {
		fmt.Println("Debug mode enabled")
	}

	defer a.close()

	if err = a.start(); err != nil {
		log.Fatalf("%+v", err)
	}

	if err = a.run(); err != nil {
		log.Fatal(err)
	}
}

func exit(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
