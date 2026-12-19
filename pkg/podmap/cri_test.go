package podmap

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	runtime "k8s.io/cri-api/pkg/apis/runtime/v1"
)

type fakeRuntime struct {
	runtime.UnimplementedRuntimeServiceServer
	containers []*runtime.Container
}

func (f *fakeRuntime) Version(context.Context, *runtime.VersionRequest) (*runtime.VersionResponse, error) {
	return &runtime.VersionResponse{}, nil
}

func (f *fakeRuntime) ListContainers(context.Context, *runtime.ListContainersRequest) (*runtime.ListContainersResponse, error) {
	return &runtime.ListContainersResponse{Containers: f.containers}, nil
}

func startFakeRuntime(t *testing.T, containers []*runtime.Container) string {
	t.Helper()

	dir, err := os.MkdirTemp("", "cri")
	if err != nil {
		t.Fatalf("MkdirTemp() error = %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})

	socket := filepath.Join(dir, "cri.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}

	server := grpc.NewServer()
	runtime.RegisterRuntimeServiceServer(server, &fakeRuntime{containers: containers})
	go func() {
		_ = server.Serve(listener)
	}()
	t.Cleanup(server.Stop)

	return socket
}

func TestListContainers(t *testing.T) {
	socket := startFakeRuntime(t, []*runtime.Container{
		{
			State: runtime.ContainerState_CONTAINER_EXITED,
			Labels: map[string]string{
				podNamespaceLabel:  "default",
				podNameLabel:       "pod-a",
				containerNameLabel: "app",
			},
		},
		{Labels: map[string]string{podNameLabel: "no-namespace"}},
		{},
	})

	client, err := NewCRIClient(socket, 5*time.Second)
	if err != nil {
		t.Fatalf("NewCRIClient() error = %v", err)
	}
	defer client.Close()

	got, err := client.ListContainers()
	if err != nil {
		t.Fatalf("ListContainers() error = %v", err)
	}

	want := ContainerInfo{Namespace: "default", PodName: "pod-a", ContainerName: "app"}
	if _, ok := got[want]; !ok || len(got) != 1 {
		t.Errorf("ListContainers() = %v, want only %v", got, want)
	}
}

func TestListContainersError(t *testing.T) {
	socket := startFakeRuntime(t, nil)

	client, err := NewCRIClient(socket, 5*time.Second)
	if err != nil {
		t.Fatalf("NewCRIClient() error = %v", err)
	}

	if err = client.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if _, err = client.ListContainers(); err == nil {
		t.Error("ListContainers() on a closed client error = nil, want error")
	}
}
