# Overhead

What the agent costs, and what happens when there are too many calls.

- [With a real workload](#with-a-real-workload)
- [One call](#one-call)
- [Few calls](#few-calls)
- [Many calls](#many-calls)
- [Two hours with stub drivers](#two-hours-with-stub-drivers)
- [Measure it yourself](#measure-it-yourself)

## With a real workload

10 minutes on each machine, in k3s:

| device | workload | CPU, % of one core | highest memory |
|--------|----------|--------------------|----------------|
| Google TPU v5e | JAX, 60137 jobs | 0.08 | 48.6 MiB |
| NVIDIA L4 | ollama, and a program that allocates and frees | 0.28 | 32.9 MiB |
| AMD MI325X | two PyTorch programs | 0.12 | 35.9 MiB |
| 8 Qualcomm Cloud AI 100 | 8 pods with SmolLM2, 113255 inferences | 8.74 | 25.9 MiB |

On the TPU, the L4 and the MI325X the programs start most of their work without a driver
call, so there is little to count. On Qualcomm and Intel devices work starts with a driver
call. In the Qualcomm run the agent counted one submit and one wait for each inference.
With one LLM on an Intel Core Ultra 7 265 (k3s, Debian 13, Linux 6.12) it used 1.5% of one
core.

These runs were made with 0.3.1 or older. Since 0.3.2 the agent reads calls in batches and
needs less CPU when calls are rare, see [Few calls](#few-calls).

![CPU and memory of the agent on the NVIDIA L4](images/agent-cost.png)

The agent on the L4 during these 10 minutes: 0.28% of one core on average, at most
0.53%, and memory between 27 and 33 MiB.

## One call

Time that the eBPF programs add:

| event | cost | measured on |
|-------|------|-------------|
| call through `drm_ioctl` | about 1.3 us | Core Ultra 7 265, Linux 6.12 |
| open of a file, with the [LSM mode](access-control.md) | about 30 ns | Core Ultra 7 265, Linux 6.12 |
| interrupt of a VFIO device | about 28 ns | a VM |

For NVIDIA the kind of hook matters. Measured on an L4 with nvdriver, because its
module can be traced in all three ways. Time of one allocation call, median of 20000
calls:

| hook | time | added |
|------|------|-------|
| none | 2121 ns | |
| fentry and fexit, small test program | 2184 ns | 63 ns |
| tracepoint, small test program | 2203 ns | 82 ns |
| kprobe and kretprobe, small test program | 2585 ns | 464 ns |
| the agent with fentry | 4233 ns | 2.1 us |
| the agent with kprobe | 4724 ns | 2.6 us |

A CUDA program makes few such calls: 1 for 173992 launches.

## Few calls

376 calls per second from 8 threads on the Core Ultra 7 265, 30 seconds for each value. This
is as many as the agent counted in the Qualcomm run:

| version | mode | CPU, % of one core | memory |
|---------|------|--------------------|--------|
| 0.3.1 | host mode | 4.3 and 6.6 | 28 and 29 MiB |
| 0.3.2 | host mode | 1.0 and 1.1 | 58 and 57 MiB |
| 0.3.2 | k3s | 0.7 and 1.1 | 50 and 30 MiB |

Containers that end quickly are counted too. 5 pods for each row, in k3s, with other load on
the same GPU. The table shows the pods with all calls counted:

| the container uses the GPU for | 0.3.1 | 0.3.2 |
|--------------------------------|-------|-------|
| 2 ms | 4 of 5 | 5 of 5 |
| 20 ms | 5 of 5 | 5 of 5 |
| 50 ms | 4 of 5 | 5 of 5 |
| 100 ms, 300 ms and 1 second | 15 of 15 | 15 of 15 |

## Many calls

Pods on the same Core Ultra 7 265 called `drm_ioctl` in a loop:

| version | calls per second | lost | CPU of the agent | memory |
|---------|------------------|------|------------------|--------|
| 0.3.2, 1 pod | 1 million | none of 45 million | 46% of one core | 29 MiB |
| older, 10 pods | 1 million | none | 64% of one core | 30 MiB |
| older, 10 pods | 5.5 million | 29% | 206% of one core | 30 MiB |

In host mode 0.3.2 missed 1 of about 30 million calls at this rate.

Lost calls are not silent. The agent counts them in
[`kubenpu_events_dropped_total`](metrics.md#lost-events).

## Two hours with stub drivers

This test had **no real GPU**. Stub drivers have the function names of the real ones
and answer the calls. So programs could start, stop and be killed all the time, and
the drivers were loaded again 11 times. Two arm64 VMs, Linux 6.8, commit `aecc90f`. The
agent was restarted after one hour, so there are two values for some rows:

| | host mode | k3s with access control |
|---|---|---|
| programs | 10,321 | 5,637 |
| calls made | 51,350,555 | 63,938,424 |
| calls, jobs and interrupt counters that were not counted | 239 | 758 |
| lost events that the agent reported | 246 | 759 |
| denied opens, made and counted | | 42,138 and 42,138 |
| forbidden opens that worked | | 4 |
| CPU, % of one core, average | 42.5 and 41.6 | 26.9 and 27.6 |
| Go heap, begin → end of the hour | 3.45 → 3.48 and 3.44 → 3.42 MiB | 3.81 → 3.86 and 3.82 → 3.90 MiB |
| resident memory, begin → end of the hour | 33.9 → 32.6 and 33.0 → 36.7 MiB | 34.1 → 34.1 and 37.7 → 36.6 MiB |
| highest resident memory | 62.0 MiB | 68.3 MiB |
| most time series at once | 21,447 | 11,734 |
| slowest scrape | 45 ms | 48 ms |

- The agent reported at least as many lost events as were really missing, so no loss
  was silent.
- In host mode most of the missing data were interrupts of programs that ended within 3
  seconds. In k3s they were calls in the first 65 seconds after a driver was loaded
  again. Later commits made this time shorter for the AMD driver.
- The 4 forbidden opens that worked were all in the gap after a driver was loaded again,
  see [limits](access-control.md#limits).
- The Go heap stayed the same within 0.1 MiB. It is measured after a garbage collection.
  "Begin" are minutes 10 to 20 after the start of the agent, "end" the last 10 minutes.

## Measure it yourself

[`hack/ioctlstorm`](../hack/ioctlstorm) makes many calls on an Intel or AMD GPU.
`measure.sh` compares two scrapes and prints the counted and lost calls, and the CPU
and memory of the agent:

```bash
hack/ioctlstorm/measure.sh http://localhost:8080 30
```

The Agent dashboard shows the same all the time.
