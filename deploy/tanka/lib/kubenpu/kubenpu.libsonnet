{
  _config:: {
    name: 'kubenpu',
    namespace: 'kubenpu',
    createNamespace: true,
    version: std.stripChars(importstr '../../../../VERSION', ' \n'),

    image: {
      repository: 'ghcr.io/jrzayev/kubenpu',
      tag: '',
      pullPolicy: 'IfNotPresent',
    },
    imagePullSecrets: [],

    config: {
      debug: 0,
      intervalSeconds: 5,
      criTimeoutSeconds: 5,
      shutdownTimeoutSeconds: 5,
      cacheTTLSeconds: 60,
      queueSize: 4096,
      driPath: '/dev/dri',
      accelPath: '/dev/accel',
      sysfsDriPath: '/sys/class/drm',
      sysfsAccelPath: '/sys/class/accel',
      cgroupRootPath: '/sys/fs/cgroup',
      criSocketPath: '/run/containerd/containerd.sock',
      schedExt: 0,
      schedHintTTLSeconds: 30,
      lsm: 'off',
      lsmAllowNamespaces: '',
      lsmDenyNamespaces: '',
      vfioPciIds: '',
    },

    mountDri: true,

    mountAccel: false,

    hostPID: false,

    sysAdmin: false,

    appArmorAnnotation: false,

    metrics: { port: 8080 },

    service: {
      enabled: true,
      type: 'ClusterIP',
      port: 8080,
      nodePort: null,
      annotations: {},
    },

    serviceMonitor: {
      enabled: false,
      interval: '30s',
      scrapeTimeout: '10s',
      labels: {},
      relabelings: [],
      metricRelabelings: [],
    },

    securityContext: {
      runAsUser: 0,
      runAsNonRoot: false,
      allowPrivilegeEscalation: false,
      readOnlyRootFilesystem: true,
      privileged: false,
      capabilities: {
        drop: ['ALL'],
        add: ['BPF', 'PERFMON'],
      },
    },

    resources: {
      requests: { cpu: '50m', memory: '64Mi' },
      limits: { memory: '256Mi' },
    },

    terminationGracePeriodSeconds: 30,

    livenessProbe: {
      initialDelaySeconds: 5,
      periodSeconds: 20,
      timeoutSeconds: 3,
      failureThreshold: 3,
    },

    readinessProbe: {
      initialDelaySeconds: 3,
      periodSeconds: 10,
      timeoutSeconds: 3,
      failureThreshold: 3,
    },

    updateStrategy: {
      type: 'RollingUpdate',
      rollingUpdate: { maxUnavailable: 1 },
    },

    priorityClassName: '',
    nodeSelector: {},
    tolerations: [{ operator: 'Exists' }],
    affinity: {},
    podAnnotations: {},
    podLabels: {},
  },

  local c = $._config,
  local criSocketDir = std.join('/', std.split(c.config.criSocketPath, '/')[:std.length(std.split(c.config.criSocketPath, '/')) - 1]),
  local imageTag = if c.image.tag != '' then c.image.tag else c.version,

  local selectorLabels = {
    'app.kubernetes.io/name': c.name,
    'app.kubernetes.io/instance': c.name,
  },

  local labels = selectorLabels {
    'app.kubernetes.io/version': c.version,
    'app.kubernetes.io/managed-by': 'tanka',
    'app.kubernetes.io/part-of': 'kubenpu',
  },

  local env = {
    KUBENPU_PORT: c.metrics.port,
    KUBENPU_DEBUG: c.config.debug,
    KUBENPU_INTERVAL: c.config.intervalSeconds,
    KUBENPU_CRI_TIMEOUT: c.config.criTimeoutSeconds,
    KUBENPU_SHUTDOWN_TIMEOUT: c.config.shutdownTimeoutSeconds,
    KUBENPU_CACHE_TTL: c.config.cacheTTLSeconds,
    KUBENPU_QUEUE_SIZE: c.config.queueSize,
    KUBENPU_DRI_PATH: c.config.driPath,
    KUBENPU_ACCEL_PATH: c.config.accelPath,
    KUBENPU_SYSFS_DRI_PATH: c.config.sysfsDriPath,
    KUBENPU_SYSFS_ACCEL_PATH: c.config.sysfsAccelPath,
    KUBENPU_CGROUP_ROOT_PATH: c.config.cgroupRootPath,
    KUBENPU_CRI_SOCKET_PATH: c.config.criSocketPath,
    KUBENPU_SCHED_EXT: c.config.schedExt,
    KUBENPU_SCHED_HINT_TTL: c.config.schedHintTTLSeconds,
    KUBENPU_LSM: c.config.lsm,
    KUBENPU_LSM_ALLOW_NAMESPACES: c.config.lsmAllowNamespaces,
    KUBENPU_LSM_DENY_NAMESPACES: c.config.lsmDenyNamespaces,
    KUBENPU_VFIO_PCI_IDS: c.config.vfioPciIds,
  },

  local capabilities = std.get(std.get(c.securityContext, 'capabilities', {}), 'add', []),
  local sysAdmin = if c.sysAdmin && !std.member(capabilities, 'SYS_ADMIN') then ['SYS_ADMIN'] else [],

  local unconfined = std.member(['audit', 'enforce'], c.config.lsm),

  local mount(name, path) = { name: name, mountPath: path, readOnly: true },
  local hostVolume(name, path) = { name: name, hostPath: { path: path, type: 'Directory' } },

  namespace: if c.createNamespace then {
    apiVersion: 'v1',
    kind: 'Namespace',
    metadata: { name: c.namespace },
  } else {},

  daemonset: {
    apiVersion: 'apps/v1',
    kind: 'DaemonSet',
    metadata: {
      name: c.name,
      namespace: c.namespace,
      labels: labels,
    },
    spec: {
      selector: { matchLabels: selectorLabels },
      updateStrategy: c.updateStrategy,
      template: {
        metadata: {
          labels: selectorLabels + c.podLabels,
          annotations: {
            'checksum/config': std.sha256(std.manifestJsonEx(c.config, '')),
          } + (if unconfined && c.appArmorAnnotation then { 'container.apparmor.security.beta.kubernetes.io/agent': 'unconfined' } else {})
          + c.podAnnotations,
        },
        spec: {
          automountServiceAccountToken: false,
          terminationGracePeriodSeconds: c.terminationGracePeriodSeconds,
          hostPID: c.hostPID,
          containers: [{
            name: 'agent',
            image: '%s:%s' % [c.image.repository, imageTag],
            imagePullPolicy: c.image.pullPolicy,
            securityContext: (if unconfined && !c.appArmorAnnotation then { appArmorProfile: { type: 'Unconfined' } } else {}) + c.securityContext
                             + (if std.length(sysAdmin) > 0 then { capabilities+: { add: capabilities + sysAdmin } } else {}),
            ports: [{ name: 'metrics', containerPort: c.metrics.port, protocol: 'TCP' }],
            env: [{ name: k, value: std.toString(env[k]) } for k in std.objectFields(env)] + [{
              name: 'NODE_NAME',
              valueFrom: { fieldRef: { fieldPath: 'spec.nodeName' } },
            }],
            livenessProbe: { httpGet: { path: '/healthz', port: 'metrics' } } + c.livenessProbe,
            readinessProbe: { httpGet: { path: '/readyz', port: 'metrics' } } + c.readinessProbe,
            resources: c.resources,
            volumeMounts: [
              mount('cgroupfs', c.config.cgroupRootPath),
              mount('sysfs', '/sys'),
            ] + (if c.mountDri then [mount('dri', c.config.driPath)] else [])
            + (if c.mountAccel then [mount('accel', c.config.accelPath)] else []) + [
              mount('cri-socket', criSocketDir),
            ],
          }],
          volumes: [
            hostVolume('cgroupfs', c.config.cgroupRootPath),
            hostVolume('sysfs', '/sys'),
          ] + (if c.mountDri then [hostVolume('dri', c.config.driPath)] else [])
          + (if c.mountAccel then [hostVolume('accel', c.config.accelPath)] else []) + [
            hostVolume('cri-socket', criSocketDir),
          ],
        }
        + (if std.length(c.imagePullSecrets) > 0 then { imagePullSecrets: c.imagePullSecrets } else {})
        + (if c.priorityClassName != '' then { priorityClassName: c.priorityClassName } else {})
        + (if std.length(c.nodeSelector) > 0 then { nodeSelector: c.nodeSelector } else {})
        + (if std.length(c.tolerations) > 0 then { tolerations: c.tolerations } else {})
        + (if std.length(c.affinity) > 0 then { affinity: c.affinity } else {}),
      },
    },
  },

  service: if c.service.enabled then {
    assert c.service.nodePort == null || c.service.type != 'ClusterIP' : 'service.nodePort requires service.type NodePort or LoadBalancer',
    apiVersion: 'v1',
    kind: 'Service',
    metadata: {
      name: c.name,
      namespace: c.namespace,
      labels: labels,
    } + (if std.length(c.service.annotations) > 0 then { annotations: c.service.annotations } else {}),
    spec: {
      type: c.service.type,
      selector: selectorLabels,
      ports: [
        { name: 'metrics', port: c.service.port, targetPort: 'metrics', protocol: 'TCP' }
        + (if c.service.nodePort != null then { nodePort: c.service.nodePort } else {}),
      ],
    } + (if c.service.type == 'ClusterIP' then { clusterIP: 'None' } else { externalTrafficPolicy: 'Local' }),
  } else {},

  serviceMonitor: if c.serviceMonitor.enabled then (
    assert c.service.enabled : 'serviceMonitor.enabled requires service.enabled';
    {
      apiVersion: 'monitoring.coreos.com/v1',
      kind: 'ServiceMonitor',
      metadata: {
        name: c.name,
        namespace: c.namespace,
        labels: labels + c.serviceMonitor.labels,
      },
      spec: {
        selector: { matchLabels: selectorLabels },
        namespaceSelector: { matchNames: [c.namespace] },
        endpoints: [
          {
            port: 'metrics',
            path: '/metrics',
            interval: c.serviceMonitor.interval,
            scrapeTimeout: c.serviceMonitor.scrapeTimeout,
            honorLabels: true,
            relabelings: [
              { sourceLabels: ['__meta_kubernetes_pod_node_name'], targetLabel: 'node' },
            ] + c.serviceMonitor.relabelings,
          }
          + (if std.length(c.serviceMonitor.metricRelabelings) > 0 then { metricRelabelings: c.serviceMonitor.metricRelabelings } else {}),
        ],
      },
    }
  ) else {},
}
