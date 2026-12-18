package webhook

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tsv1alpha1 "github.com/davefinster/tsinject/api/v1alpha1"
)

const (
	// hostPortName names the port on the sidecar; hostPortEnv is where
	// tailscaled reads the UDP port to listen on (the default of its --port).
	hostPortName = "tailscaled"
	hostPortEnv  = "PORT"

	// hostPortHold is how long a port just handed out stays taken without a
	// pod to show for it: the gap between admitting a pod and seeing it in
	// the pod cache.
	hostPortHold = 2 * time.Minute
)

// HostPorts gives a sidecar a UDP port of its own: tailscaled listens on it,
// and the node publishes the same port as a hostPort.
//
// Without it tailscaled takes a random port and reaches the world through
// the node's masquerade, which keeps a short UDP exchange for 30 s (Linux's
// nf_conntrack_udp_timeout). A packet from that peer arriving later is no
// longer the pod's flow: the node gives it to itself, and the entry it
// leaves holds the pod's port towards that peer. The pod's next packet to
// the peer is then masqueraded from another, random port, and so is every
// destination new after it, while older flows keep the first. Tailscale
// reports such a socket as a mapping that varies by destination -- hard NAT
// -- until the pod restarts. A hostPort is a rule for the port instead of a
// memory of the flow: whatever arrives for it goes to the pod, so nothing
// can hold it, and the pod keeps one port towards every destination.
//
// The port is the pod's, not the workload's, so replicas and the two pods
// of a rolling update never ask a node for the same one. It has to be
// chosen here, at admission: a pod's ports cannot change once it exists,
// not even while it is gated. The pod's node is not known yet, so a port
// is one no injected pod publishes anywhere in the cluster. That is more
// than the nodes need, and it is what a router in front of them needs when
// it keeps source ports: no two pods then reach it from the same one.
type HostPorts struct {
	// Min and Max bound the range the ports come from, inclusive.
	Min, Max int32
	// Default decides for a pod without the HostPortAnnotation.
	Default bool

	mu   sync.Mutex
	held map[int32]time.Time // handed out, and until when that alone keeps it taken

	now  func() time.Time // time.Now; tests replace both
	pick func(n int) int  // rand.IntN
}

// NewHostPorts builds the allocator for a "min-max" range. An empty range
// is the feature turned off: nil, which every method takes.
func NewHostPorts(portRange string, byDefault bool) (*HostPorts, error) {
	if strings.TrimSpace(portRange) == "" {
		if byDefault {
			return nil, fmt.Errorf("host ports by default need a range to take them from")
		}
		return nil, nil
	}
	lo, hi, ok := strings.Cut(strings.TrimSpace(portRange), "-")
	min, errMin := strconv.ParseUint(strings.TrimSpace(lo), 10, 16)
	max, errMax := strconv.ParseUint(strings.TrimSpace(hi), 10, 16)
	if !ok || errMin != nil || errMax != nil {
		return nil, fmt.Errorf("host port range %q is not min-max, two ports", portRange)
	}
	if min == 0 || min > max {
		return nil, fmt.Errorf("host port range %q is empty or starts at 0", portRange)
	}
	return &HostPorts{Min: int32(min), Max: int32(max), Default: byDefault}, nil
}

// wanted says whether the pod gets a host port, and refuses an annotation
// that cannot be honoured: said out loud at admission, where its author
// sees it, instead of a sidecar quietly left on a random port.
func (h *HostPorts) wanted(pod *corev1.Pod) (bool, error) {
	raw, asked := pod.Annotations[tsv1alpha1.HostPortAnnotation]
	want := h != nil && h.Default
	if asked {
		switch raw {
		case "true":
			want = true
		case "false":
			want = false
		default:
			return false, fmt.Errorf("%s: %q is neither \"true\" nor \"false\"", tsv1alpha1.HostPortAnnotation, raw)
		}
	}
	if !want {
		return false, nil
	}
	// From here an annotation asking for a port is a contradiction to
	// refuse, and a default is something that quietly does not apply.
	switch {
	case h == nil:
		return false, fmt.Errorf("%s: this operator was given no --host-port-range to take a port from", tsv1alpha1.HostPortAnnotation)
	case pod.Spec.HostNetwork:
		if asked {
			return false, fmt.Errorf("%s: a hostNetwork pod is on the node's address already; it has no port to publish", tsv1alpha1.HostPortAnnotation)
		}
		return false, nil
	case envAnnotationSets(pod, hostPortEnv):
		if asked {
			return false, fmt.Errorf("%s sets %s, which a host port chooses; drop one of the two", tsv1alpha1.EnvAnnotation, hostPortEnv)
		}
		return false, nil
	}
	return true, nil
}

// envAnnotationSets reports whether the pod's EnvAnnotation names the
// variable, the way mergeAnnotationEnv reads it.
func envAnnotationSets(pod *corev1.Pod, name string) bool {
	for line := range strings.SplitSeq(pod.Annotations[tsv1alpha1.EnvAnnotation], "\n") {
		if key, _, found := strings.Cut(strings.TrimSpace(line), "="); found && key == name {
			return true
		}
	}
	return false
}

// allocate picks a port that no injected pod publishes and that was not
// just handed out. Injected pods are all the reader has to hold (the
// operator's pod cache is scoped to them), so the range must be one nothing
// else on the nodes uses.
//
// The pick is random, not the lowest free port: two replicas of the
// operator admitting at once would both take the lowest, and neither can
// see what the other handed out. Should two pods get the same port all the
// same, the scheduler keeps them off one node.
//
// hold keeps the port taken until its pod can be in the cache; a dry run
// creates no pod and holds nothing.
func (h *HostPorts) allocate(ctx context.Context, pods client.Reader, hold bool) (int32, error) {
	list := &corev1.PodList{}
	if err := pods.List(ctx, list, client.MatchingLabels{tsv1alpha1.InjectLabel: tsv1alpha1.InjectLabelValue}); err != nil {
		return 0, fmt.Errorf("listing the pods that hold host ports: %w", err)
	}
	taken := map[int32]bool{}
	for i := range list.Items {
		pod := &list.Items[i]
		// A finished pod's sandbox is gone, and its port with it.
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		for _, containers := range [][]corev1.Container{pod.Spec.InitContainers, pod.Spec.Containers} {
			for _, container := range containers {
				for _, port := range container.Ports {
					if port.HostPort != 0 && port.Protocol == corev1.ProtocolUDP {
						taken[port.HostPort] = true
					}
				}
			}
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	if h.now != nil {
		now = h.now()
	}
	for port, until := range h.held {
		if !now.Before(until) {
			delete(h.held, port)
		}
	}
	free := make([]int32, 0, h.Max-h.Min+1)
	for port := h.Min; port <= h.Max; port++ {
		if _, held := h.held[port]; !held && !taken[port] {
			free = append(free, port)
		}
	}
	if len(free) == 0 {
		return 0, fmt.Errorf("every port of %d-%d is taken", h.Min, h.Max)
	}
	pick := rand.IntN
	if h.pick != nil {
		pick = h.pick
	}
	port := free[pick(len(free))]
	if hold {
		if h.held == nil {
			h.held = map[int32]time.Time{}
		}
		h.held[port] = now.Add(hostPortHold)
	}
	return port, nil
}

// publishHostPort makes tailscaled listen on the port and has the node map
// its own UDP port of the same number to it.
func publishHostPort(container *corev1.Container, port int32) {
	container.Env = append(container.Env, corev1.EnvVar{Name: hostPortEnv, Value: strconv.Itoa(int(port))})
	container.Ports = append(container.Ports, corev1.ContainerPort{
		Name:          hostPortName,
		ContainerPort: port,
		HostPort:      port,
		Protocol:      corev1.ProtocolUDP,
	})
}
