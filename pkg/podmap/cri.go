//
// Created by Javid Rzayev on 12.08.26.
//

package podmap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	runtime "k8s.io/cri-api/pkg/apis/runtime/v1"
)

const podNamespaceLabel = "io.kubernetes.pod.namespace"
const podNameLabel = "io.kubernetes.pod.name"
const containerNameLabel = "io.kubernetes.container.name"

const maxListResponseBytes = 16 * 1024 * 1024

var ErrContainerNotFound = errors.New("container not found in CRI")
var ErrEventsNotSupported = errors.New("container events are not supported by the CRI runtime")

type ContainerInfo struct {
	Namespace     string
	PodName       string
	ContainerName string
}

type Sandbox struct {
	Namespace string
	Name      string
	UID       string
	Ready     bool
}

type CRIClient struct {
	conn       *grpc.ClientConn
	client     runtime.RuntimeServiceClient
	criTimeout time.Duration
}

func NewCRIClient(socket string, criTimeout time.Duration) (*CRIClient, error) {
	if socket == "" {
		return nil, errors.New("CRI socket is empty")
	}

	conn, err := grpc.NewClient(
		"passthrough:///cri",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("create CRI client for socket %q: %w", socket, err)
	}

	client := &CRIClient{
		conn:       conn,
		client:     runtime.NewRuntimeServiceClient(conn),
		criTimeout: criTimeout,
	}

	ctx, cancel := context.WithTimeout(context.Background(), criTimeout)
	defer cancel()

	_, err = client.client.Version(ctx, &runtime.VersionRequest{})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("connect to CRI socket %q: %w", socket, err)
	}

	return client, nil
}

func (c *CRIClient) ContainerNames(containerID string) (ContainerInfo, error) {
	if containerID == "" {
		return ContainerInfo{}, errors.New("container ID is empty")
	}

	newCtx := context.Background()
	ctx, cancel := context.WithTimeout(newCtx, c.criTimeout)
	defer cancel()

	resp, err := c.client.ContainerStatus(ctx, &runtime.ContainerStatusRequest{
		ContainerId: containerID,
		Verbose:     false,
	})
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return ContainerInfo{}, fmt.Errorf(
				"%w: %s",
				ErrContainerNotFound,
				containerID,
			)
		}

		return ContainerInfo{}, fmt.Errorf(
			"get status for container %q: %w",
			containerID,
			err,
		)
	}

	if resp == nil || resp.Status == nil {
		return ContainerInfo{}, fmt.Errorf(
			"CRI returned empty status for container %q",
			containerID,
		)
	}

	info, ok := infoFromLabels(resp.Status.Labels)
	if !ok {
		return ContainerInfo{}, fmt.Errorf(
			"%w: container %q has no Kubernetes labels",
			ErrNotPod,
			containerID,
		)
	}

	return info, nil
}

func (c *CRIClient) ListContainers() (map[ContainerInfo]struct{}, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.criTimeout)
	defer cancel()

	resp, err := c.client.ListContainers(
		ctx,
		&runtime.ListContainersRequest{},
		grpc.MaxCallRecvMsgSize(maxListResponseBytes),
	)
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}

	containers := make(map[ContainerInfo]struct{}, len(resp.GetContainers()))
	for _, container := range resp.GetContainers() {
		if info, ok := infoFromLabels(container.GetLabels()); ok {
			containers[info] = struct{}{}
		}
	}

	return containers, nil
}

func (c *CRIClient) ListSandboxes(ctx context.Context) ([]Sandbox, error) {
	ctx, cancel := context.WithTimeout(ctx, c.criTimeout)
	defer cancel()

	resp, err := c.client.ListPodSandbox(
		ctx,
		&runtime.ListPodSandboxRequest{},
		grpc.MaxCallRecvMsgSize(maxListResponseBytes),
	)
	if err != nil {
		c.conn.ResetConnectBackoff()
		return nil, fmt.Errorf("list pod sandboxes: %w", err)
	}

	sandboxes := make([]Sandbox, 0, len(resp.GetItems()))
	for _, item := range resp.GetItems() {
		metadata := item.GetMetadata()
		if metadata.GetUid() == "" || metadata.GetNamespace() == "" {
			continue
		}

		sandboxes = append(sandboxes, Sandbox{
			Namespace: metadata.GetNamespace(),
			Name:      metadata.GetName(),
			UID:       metadata.GetUid(),
			Ready:     item.GetState() == runtime.PodSandboxState_SANDBOX_READY,
		})
	}

	return sandboxes, nil
}

func (c *CRIClient) WatchContainerEvents(ctx context.Context, notify func()) error {
	stream, err := c.client.GetContainerEvents(
		ctx,
		&runtime.GetEventsRequest{},
		grpc.MaxCallRecvMsgSize(maxListResponseBytes),
	)
	if err != nil {
		return containerEventsError(err)
	}

	for {
		if _, err = stream.Recv(); err != nil {
			return containerEventsError(err)
		}

		notify()
	}
}

func containerEventsError(err error) error {
	if status.Code(err) == codes.Unimplemented {
		return fmt.Errorf("%w: %w", ErrEventsNotSupported, err)
	}

	return fmt.Errorf("read container events: %w", err)
}

func infoFromLabels(labels map[string]string) (ContainerInfo, bool) {
	info := ContainerInfo{
		Namespace:     labels[podNamespaceLabel],
		PodName:       labels[podNameLabel],
		ContainerName: labels[containerNameLabel],
	}

	return info, info.Namespace != "" && info.PodName != "" && info.ContainerName != ""
}

func (c *CRIClient) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}

	return c.conn.Close()
}
