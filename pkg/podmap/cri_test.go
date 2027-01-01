package podmap

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	runtime "k8s.io/cri-api/pkg/apis/runtime/v1"
)

type fakeRuntime struct {
	runtime.UnimplementedRuntimeServiceServer
	containers []*runtime.Container
	sandboxes  []*runtime.PodSandbox
	events     []*runtime.ContainerEventResponse
}

func (f *fakeRuntime) Version(context.Context, *runtime.VersionRequest) (*runtime.VersionResponse, error) {
	return &runtime.VersionResponse{}, nil
}

func (f *fakeRuntime) ListContainers(context.Context, *runtime.ListContainersRequest) (*runtime.ListContainersResponse, error) {
	return &runtime.ListContainersResponse{Containers: f.containers}, nil
}

func (f *fakeRuntime) ContainerStatus(_ context.Context, r *runtime.ContainerStatusRequest) (*runtime.ContainerStatusResponse, error) {
	for _, container := range f.containers {
		if container.Id == r.ContainerId {
			return &runtime.ContainerStatusResponse{Status: &runtime.ContainerStatus{Id: container.Id, Labels: container.Labels}}, nil
		}
	}

	return nil, status.Error(codes.NotFound, r.ContainerId)
}

func (f *fakeRuntime) ListPodSandbox(context.Context, *runtime.ListPodSandboxRequest) (*runtime.ListPodSandboxResponse, error) {
	return &runtime.ListPodSandboxResponse{Items: f.sandboxes}, nil
}

func (f *fakeRuntime) GetContainerEvents(r *runtime.GetEventsRequest, s runtime.RuntimeService_GetContainerEventsServer) error {
	if f.events == nil {
		return f.UnimplementedRuntimeServiceServer.GetContainerEvents(r, s)
	}

	for _, event := range f.events {
		if err := s.Send(event); err != nil {
			return err
		}
	}

	return nil
}

func startFakeRuntime(t *testing.T, containers []*runtime.Container) string {
	t.Helper()

	return serveFakeRuntime(t, &fakeRuntime{containers: containers})
}

func serveFakeRuntime(t *testing.T, fake *fakeRuntime) string {
	t.Helper()

	socket := tempSocket(t)
	listenFakeRuntime(t, socket, fake)

	return socket
}

func tempSocket(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("", "cri")
	if err != nil {
		t.Fatalf("MkdirTemp() error = %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})

	return filepath.Join(dir, "cri.sock")
}

func listenFakeRuntime(t *testing.T, socket string, fake *fakeRuntime) *grpc.Server {
	t.Helper()

	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}

	server := grpc.NewServer()
	runtime.RegisterRuntimeServiceServer(server, fake)
	go func() {
		_ = server.Serve(listener)
	}()
	t.Cleanup(server.Stop)

	return server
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

func newFakeClient(t *testing.T, fake *fakeRuntime) *CRIClient {
	t.Helper()

	client, err := NewCRIClient(serveFakeRuntime(t, fake), 5*time.Second)
	if err != nil {
		t.Fatalf("NewCRIClient() error = %v", err)
	}
	t.Cleanup(func() {
		_ = client.Close()
	})

	return client
}

func TestListSandboxes(t *testing.T) {
	client := newFakeClient(t, &fakeRuntime{sandboxes: []*runtime.PodSandbox{
		{Metadata: &runtime.PodSandboxMetadata{Namespace: "ns", Name: "ready", Uid: "uid-1"}},
		{
			Metadata: &runtime.PodSandboxMetadata{Namespace: "ns", Name: "stopped", Uid: "uid-2"},
			State:    runtime.PodSandboxState_SANDBOX_NOTREADY,
		},
		{Metadata: &runtime.PodSandboxMetadata{Namespace: "ns", Name: "no-uid"}},
		{},
	}})

	got, err := client.ListSandboxes(context.Background())
	if err != nil {
		t.Fatalf("ListSandboxes() error = %v", err)
	}

	want := []Sandbox{
		{Namespace: "ns", Name: "ready", UID: "uid-1", Ready: true},
		{Namespace: "ns", Name: "stopped", UID: "uid-2"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("ListSandboxes() = %+v, want %+v", got, want)
	}
}

func TestListSandboxesReconnects(t *testing.T) {
	socket := tempSocket(t)
	server := listenFakeRuntime(t, socket, &fakeRuntime{})

	client, err := NewCRIClient(socket, 5*time.Second)
	if err != nil {
		t.Fatalf("NewCRIClient() error = %v", err)
	}
	defer client.Close()

	server.Stop()
	for range 3 {
		if _, err = client.ListSandboxes(context.Background()); err == nil {
			t.Fatal("ListSandboxes() without a runtime error = nil, want error")
		}
	}

	listenFakeRuntime(t, socket, &fakeRuntime{})
	for range 50 {
		if _, err = client.ListSandboxes(context.Background()); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("ListSandboxes() after the runtime is back error = %v, want nil", err)
}

func TestWatchContainerEvents(t *testing.T) {
	events := []*runtime.ContainerEventResponse{{ContainerId: "a"}, {ContainerId: "b"}}
	count := 0
	notify := func() {
		count++
	}

	err := newFakeClient(t, &fakeRuntime{events: events}).WatchContainerEvents(context.Background(), notify)
	if err == nil || errors.Is(err, ErrEventsNotSupported) {
		t.Errorf("WatchContainerEvents() after the stream ends error = %v, want a read error", err)
	}
	if count != len(events) {
		t.Errorf("notify() called %d times, want %d", count, len(events))
	}

	err = newFakeClient(t, &fakeRuntime{}).WatchContainerEvents(context.Background(), notify)
	if !errors.Is(err, ErrEventsNotSupported) {
		t.Errorf("WatchContainerEvents() without support error = %v, want ErrEventsNotSupported", err)
	}
}
