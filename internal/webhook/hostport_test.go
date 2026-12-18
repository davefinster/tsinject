package webhook

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	tsv1alpha1 "github.com/davefinster/tsinject/api/v1alpha1"
)

// hostPortOf is the host port the sidecar was given, 0 for none. It fails
// the test unless the three places the port lives agree: what tailscaled is
// told to listen on, the container port, and the port the node publishes.
func hostPortOf(t *testing.T, pod *corev1.Pod) int32 {
	t.Helper()
	ts := findContainer(pod, SidecarName)
	if ts == nil {
		t.Fatal("tailscale container not injected")
	}
	env, hasEnv := envValue(ts, "PORT")
	if len(ts.Ports) == 0 {
		if hasEnv {
			t.Fatalf("PORT=%s on a sidecar that publishes nothing", env)
		}
		return 0
	}
	if len(ts.Ports) != 1 {
		t.Fatalf("sidecar ports = %+v, want one", ts.Ports)
	}
	p := ts.Ports[0]
	if p.Protocol != corev1.ProtocolUDP || p.Name != "tailscaled" || p.HostPort != p.ContainerPort {
		t.Fatalf("sidecar port = %+v, want UDP, named tailscaled, the same number on the node and in the pod", p)
	}
	if env != strconv.Itoa(int(p.HostPort)) {
		t.Fatalf("tailscaled listens on PORT=%q but the node publishes %d", env, p.HostPort)
	}
	for _, c := range pod.Spec.Containers {
		if c.Name != SidecarName && len(c.Ports) != 0 {
			t.Fatalf("container %s was given ports: %+v", c.Name, c.Ports)
		}
	}
	return p.HostPort
}

func hostPortMutator(t *testing.T, min, max int32, byDefault bool, objs ...client.Object) *PodMutator {
	t.Helper()
	m := newMutator(t, objs...)
	m.HostPorts = &HostPorts{Min: min, Max: max, Default: byDefault}
	return m
}

func admit(t *testing.T, m *PodMutator, pod *corev1.Pod) (*corev1.Pod, admission.Response) {
	t.Helper()
	req := podRequest(t, "team-a", pod)
	resp := m.Handle(context.Background(), req)
	return mutatedFromResponse(t, req, resp), resp
}

// portHolder is an injected pod already in the cluster publishing a port.
func portHolder(name string, phase corev1.PodPhase, port corev1.ContainerPort) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "elsewhere",
			Labels: map[string]string{tsv1alpha1.InjectLabel: tsv1alpha1.InjectLabelValue},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{
			{Name: "app", Image: "alpine"},
			{Name: SidecarName, Image: testImage, Ports: []corev1.ContainerPort{port}},
		}},
		Status: corev1.PodStatus{Phase: phase},
	}
}

func TestNewHostPorts(t *testing.T) {
	if h, err := NewHostPorts("", false); h != nil || err != nil {
		t.Errorf("no range is the feature off, not an error: %v, %v", h, err)
	}
	if _, err := NewHostPorts("", true); err == nil {
		t.Error("host ports by default with no range to take them from must not start")
	}
	h, err := NewHostPorts(" 20000-27999 ", true)
	if err != nil || h.Min != 20000 || h.Max != 27999 || !h.Default {
		t.Errorf("NewHostPorts = %+v, %v", h, err)
	}
	if h, err := NewHostPorts("20000-20000", false); err != nil || h.Min != h.Max {
		t.Errorf("a range of one port is a range: %+v, %v", h, err)
	}
	for _, bad := range []string{"20000", "27999-20000", "0-100", "20000-70000", "a-b", "20000-", "-20000"} {
		if _, err := NewHostPorts(bad, false); err == nil {
			t.Errorf("range %q was accepted", bad)
		}
	}
}

// An operator without a range changes nothing for a pod that does not ask.
func TestNoHostPortWithoutARange(t *testing.T) {
	m := newMutator(t)
	pod, resp := admit(t, m, basicPod(nil))
	if got := hostPortOf(t, pod); got != 0 || len(resp.Warnings) != 0 {
		t.Errorf("host port %d, warnings %v", got, resp.Warnings)
	}
	pod, _ = admit(t, m, basicPod(map[string]string{tsv1alpha1.HostPortAnnotation: "false"}))
	if got := hostPortOf(t, pod); got != 0 {
		t.Errorf("host port %d for a pod declining one", got)
	}
}

func TestHostPortOnlyWhenAsked(t *testing.T) {
	m := hostPortMutator(t, 20000, 20099, false)
	pod, _ := admit(t, m, basicPod(nil))
	if got := hostPortOf(t, pod); got != 0 {
		t.Errorf("host port %d for a pod that did not ask, with the default off", got)
	}
	pod, resp := admit(t, m, basicPod(map[string]string{tsv1alpha1.HostPortAnnotation: "true"}))
	if got := hostPortOf(t, pod); got < 20000 || got > 20099 {
		t.Errorf("host port %d is outside 20000-20099", got)
	}
	if len(resp.Warnings) != 0 {
		t.Errorf("warnings on a pod that got its port: %v", resp.Warnings)
	}
}

func TestHostPortByDefault(t *testing.T) {
	m := hostPortMutator(t, 20000, 20099, true)
	pod, _ := admit(t, m, basicPod(nil))
	if got := hostPortOf(t, pod); got == 0 {
		t.Error("no host port, with the default on")
	}
	pod, _ = admit(t, m, basicPod(map[string]string{tsv1alpha1.HostPortAnnotation: "false"}))
	if got := hostPortOf(t, pod); got != 0 {
		t.Errorf("host port %d for a pod declining one", got)
	}

	// A default does not apply where it cannot; only an explicit ask is a
	// contradiction worth refusing.
	onHost := basicPod(nil)
	onHost.Spec.HostNetwork = true
	pod, _ = admit(t, m, onHost)
	if got := hostPortOf(t, pod); got != 0 {
		t.Errorf("host port %d on a hostNetwork pod", got)
	}
	ownPort := basicPod(map[string]string{tsv1alpha1.EnvAnnotation: "TS_USERSPACE=false\nPORT=41641"})
	pod, _ = admit(t, m, ownPort)
	ts := findContainer(pod, SidecarName)
	if got, _ := envValue(ts, "PORT"); got != "41641" || len(ts.Ports) != 0 {
		t.Errorf("a pod choosing its own PORT keeps it: PORT=%q, ports %+v", got, ts.Ports)
	}
}

func TestHostPortRefusals(t *testing.T) {
	ask := map[string]string{tsv1alpha1.HostPortAnnotation: "true"}
	onHost := basicPod(ask)
	onHost.Spec.HostNetwork = true
	for name, tc := range map[string]struct {
		m    *PodMutator
		pod  *corev1.Pod
		want string
	}{
		"neither true nor false": {hostPortMutator(t, 20000, 20099, true),
			basicPod(map[string]string{tsv1alpha1.HostPortAnnotation: "yes"}), `neither "true" nor "false"`},
		"asked of an operator with no range": {newMutator(t), basicPod(ask), "--host-port-range"},
		"hostNetwork":                        {hostPortMutator(t, 20000, 20099, false), onHost, "hostNetwork"},
		"a PORT of its own": {hostPortMutator(t, 20000, 20099, false),
			basicPod(map[string]string{tsv1alpha1.HostPortAnnotation: "true", tsv1alpha1.EnvAnnotation: "PORT=41641"}), "sets PORT"},
	} {
		resp := tc.m.Handle(context.Background(), podRequest(t, "team-a", tc.pod))
		if resp.Allowed {
			t.Errorf("%s: admitted", name)
			continue
		}
		if msg := resp.Result.Message; !strings.Contains(msg, tc.want) || !strings.Contains(msg, "tailscale-") {
			t.Errorf("%s: denial %q does not say %q", name, msg, tc.want)
		}
	}
}

// Ports already published by injected pods are left alone, whichever
// container holds them; a finished pod and a TCP port hold nothing. Pods
// admitted one after another -- replicas of one workload -- each get their
// own, and when the range is used up the pod still starts, with a warning.
func TestHostPortsAreDistinctAndAvoidThoseInUse(t *testing.T) {
	udp := func(p int32) corev1.ContainerPort {
		return corev1.ContainerPort{ContainerPort: p, HostPort: p, Protocol: corev1.ProtocolUDP}
	}
	initHolder := portHolder("init-holder", corev1.PodPending, corev1.ContainerPort{})
	initHolder.Spec.Containers[1].Ports = nil
	initHolder.Spec.InitContainers = []corev1.Container{{Name: "setup", Image: "alpine", Ports: []corev1.ContainerPort{udp(20004)}}}
	m := hostPortMutator(t, 20000, 20005, false,
		portHolder("running", corev1.PodRunning, udp(20000)),
		portHolder("finished", corev1.PodSucceeded, udp(20001)),
		portHolder("failed", corev1.PodFailed, udp(20002)),
		portHolder("tcp", corev1.PodRunning, corev1.ContainerPort{ContainerPort: 20003, HostPort: 20003, Protocol: corev1.ProtocolTCP}),
		portHolder("unpublished", corev1.PodRunning, corev1.ContainerPort{ContainerPort: 20005, Protocol: corev1.ProtocolUDP}),
		initHolder,
	)
	free := map[int32]bool{20001: true, 20002: true, 20003: true, 20005: true}
	ask := map[string]string{tsv1alpha1.HostPortAnnotation: "true"}
	for i, n := 0, len(free); i < n; i++ {
		pod, resp := admit(t, m, basicPod(ask))
		got := hostPortOf(t, pod)
		if !free[got] {
			t.Fatalf("pod %d got port %d: in use, handed out before, or outside the range (left: %v)", i, got, free)
		}
		delete(free, got)
		if len(resp.Warnings) != 0 {
			t.Errorf("pod %d: warnings %v", i, resp.Warnings)
		}
	}
	if len(free) != 0 {
		t.Fatalf("ports never handed out: %v", free)
	}

	pod, resp := admit(t, m, basicPod(ask))
	if got := hostPortOf(t, pod); got != 0 {
		t.Errorf("port %d from a range with none left", got)
	}
	if len(resp.Warnings) != 1 || !strings.Contains(resp.Warnings[0], "20000-20005") {
		t.Errorf("a pod admitted without its port must say so: %v", resp.Warnings)
	}
}

// A port handed out is held only until its pod can be in the cache: after
// that the pods themselves are the record, and a pod that never appeared
// gives the port back.
func TestHostPortHoldExpires(t *testing.T) {
	m := hostPortMutator(t, 20000, 20000, false)
	now := time.Unix(1_700_000_000, 0)
	m.HostPorts.now = func() time.Time { return now }
	ask := map[string]string{tsv1alpha1.HostPortAnnotation: "true"}

	pod, _ := admit(t, m, basicPod(ask))
	if got := hostPortOf(t, pod); got != 20000 {
		t.Fatalf("first pod got %d", got)
	}
	now = now.Add(hostPortHold - time.Second)
	pod, _ = admit(t, m, basicPod(ask))
	if got := hostPortOf(t, pod); got != 0 {
		t.Fatalf("port %d handed out twice within the hold", got)
	}
	now = now.Add(2 * time.Second)
	pod, _ = admit(t, m, basicPod(ask))
	if got := hostPortOf(t, pod); got != 20000 {
		t.Fatalf("the port of a pod that never appeared was not given back: got %d", got)
	}
}

// A dry run creates no pod, so it must not take a port away from one.
func TestHostPortDryRunHoldsNothing(t *testing.T) {
	m := hostPortMutator(t, 20000, 20000, false)
	ask := map[string]string{tsv1alpha1.HostPortAnnotation: "true"}
	dry := true
	for i := 0; i < 3; i++ {
		req := podRequest(t, "team-a", basicPod(ask))
		req.DryRun = &dry
		if got := hostPortOf(t, mutatedFromResponse(t, req, m.Handle(context.Background(), req))); got != 20000 {
			t.Fatalf("dry run %d got %d", i, got)
		}
	}
	pod, _ := admit(t, m, basicPod(ask))
	if got := hostPortOf(t, pod); got != 20000 {
		t.Fatalf("the dry runs kept the port: got %d", got)
	}
}

// The API server may call the webhook again for a pod it already mutated
// (reinvocationPolicy: IfNeeded). That pod has its port: it gets no second
// one, and takes none from the range.
func TestReinvokedPodKeepsItsHostPort(t *testing.T) {
	m := hostPortMutator(t, 20000, 20001, true)
	first, _ := admit(t, m, basicPod(nil))
	port := hostPortOf(t, first)
	if port == 0 {
		t.Fatal("no host port")
	}
	resp := m.Handle(context.Background(), podRequest(t, "team-a", first))
	if !resp.Allowed || len(resp.Patches) != 0 {
		t.Fatalf("a pod that has its sidecar was mutated again: allowed=%v patches=%v", resp.Allowed, resp.Patches)
	}
	second, _ := admit(t, m, basicPod(nil))
	if got := hostPortOf(t, second); got == 0 || got == port {
		t.Fatalf("after a reinvocation the next pod got %d, want the range's other port (first has %d)", got, port)
	}
}

// A denied pod takes no port with it: the port is chosen last.
func TestDeniedPodHoldsNoHostPort(t *testing.T) {
	m := hostPortMutator(t, 20000, 20000, true)
	resp := m.Handle(context.Background(), podRequest(t, "team-a", fedPod(map[string]string{tsv1alpha1.AudienceAnnotation: ""})))
	if resp.Allowed {
		t.Fatal("a federated pod without its audience must be denied")
	}
	pod, _ := admit(t, m, basicPod(nil))
	if got := hostPortOf(t, pod); got != 20000 {
		t.Fatalf("the denied pod kept the port: got %d", got)
	}
}

func TestFederatedPodGetsAHostPort(t *testing.T) {
	m := hostPortMutator(t, 20000, 20099, false)
	pod, _ := admit(t, m, fedPod(map[string]string{tsv1alpha1.HostPortAnnotation: "true"}))
	if got := hostPortOf(t, pod); got < 20000 || got > 20099 {
		t.Errorf("host port %d is outside 20000-20099", got)
	}
	if got, _ := envValue(findContainer(pod, SidecarName), "TS_CLIENT_ID"); got != "TFED-kAbc123CNTRL" {
		t.Errorf("TS_CLIENT_ID = %q", got)
	}
}

// The pick is spread over the free ports, so that two operator replicas
// admitting at once rarely choose alike.
func TestHostPortPickIsSpread(t *testing.T) {
	m := hostPortMutator(t, 20000, 20999, false)
	ask := map[string]string{tsv1alpha1.HostPortAnnotation: "true"}
	dry := true
	seen := map[int32]bool{}
	for i := 0; i < 40; i++ {
		req := podRequest(t, "team-a", basicPod(ask))
		req.DryRun = &dry
		seen[hostPortOf(t, mutatedFromResponse(t, req, m.Handle(context.Background(), req)))] = true
	}
	if len(seen) < 20 {
		t.Errorf("40 picks from 1000 free ports landed on only %d", len(seen))
	}
}
