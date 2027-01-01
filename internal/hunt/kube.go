package hunt

import (
	"encoding/json"
	"strings"

	"github.com/Phuc1/stalecopy/internal/issue"
)

type container struct {
	Name    string   `json:"name"`
	Image   string   `json:"image"`
	Command []string `json:"command"`
	Args    []string `json:"args"`
	Env     []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"env"`
	Security struct {
		Privileged bool `json:"privileged"`
	} `json:"securityContext"`
}

type podSpec struct {
	HostPID     bool        `json:"hostPID"`
	HostNetwork bool        `json:"hostNetwork"`
	Containers  []container `json:"containers"`
	Init        []container `json:"initContainers"`
	Ephemeral   []container `json:"ephemeralContainers"`
	Volumes     []struct {
		HostPath *struct {
			Path string `json:"path"`
		} `json:"hostPath"`
	} `json:"volumes"`
}

type object struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Name      string            `json:"name"`
		Namespace string            `json:"namespace"`
		Labels    map[string]string `json:"labels"`
		Owners    []any             `json:"ownerReferences"`
	} `json:"metadata"`
	Items []json.RawMessage `json:"items"`
	Spec  json.RawMessage   `json:"spec"`
	Role  struct {
		Name string `json:"name"`
	} `json:"roleRef"`
	Subjects []struct {
		Kind      string `json:"kind"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"subjects"`
	Webhooks []struct {
		Name   string `json:"name"`
		Client struct {
			URL string `json:"url"`
		} `json:"clientConfig"`
	} `json:"webhooks"`
}

// kube reads what "kubectl get ... -o json" writes.
func (h *hunter) kube(rel string, b []byte) {
	var o object
	if err := json.Unmarshal(b, &o); err != nil {
		h.r.Skipped = append(h.r.Skipped, rel+": not readable as a Kubernetes export")
		return
	}
	if len(o.Items) == 0 {
		h.kubeObject(rel, &o)
		return
	}
	for _, i := range o.Items {
		var x object
		if json.Unmarshal(i, &x) == nil {
			h.kubeObject(rel, &x)
		}
	}
}

func (h *hunter) kubeObject(rel string, o *object) {
	id := o.Kind + " " + o.Metadata.Namespace + "/" + o.Metadata.Name
	// Nodes, network plugins and the like need wide rights.
	system := o.Metadata.Namespace == "kube-system" || strings.HasPrefix(o.Metadata.Name, "system:") || strings.HasPrefix(o.Metadata.Name, "kubeadm:")
	switch o.Kind {
	case "ClusterRoleBinding", "RoleBinding":
		if o.Role.Name != "cluster-admin" && o.Role.Name != "admin" {
			return
		}
		for _, s := range o.Subjects {
			switch {
			case s.Name == "system:anonymous" || s.Name == "system:unauthenticated":
				h.add("hunt-kube-open-rights", issue.High, rel, 0, id+" gives "+o.Role.Name+" to visitors without login", "delete this binding now, then read the audit log for requests by "+s.Name)
			case s.Name == "system:authenticated" || s.Name == "system:serviceaccounts" || (s.Kind == "ServiceAccount" && s.Name == "default"):
				h.add("hunt-kube-open-rights", issue.High, rel, 0, id+" gives "+o.Role.Name+" to "+s.Name+", so every pod or account of that group may do everything", "give a small role to the one account that needs it")
			case s.Kind == "ServiceAccount" && !system:
				h.add("hunt-kube-admin-account", issue.Low, rel, 0, id+" gives "+o.Role.Name+" to the service account "+s.Namespace+"/"+s.Name, "check that you know this account")
			}
		}
		return
	case "MutatingWebhookConfiguration":
		for _, w := range o.Webhooks {
			if w.Client.URL != "" {
				h.add("hunt-kube-webhook-outside", issue.High, rel, 0, id+" lets an address outside the cluster change every new object: "+short(w.Client.URL), "check that you know this service")
			}
		}
		return
	}
	spec := podOf(o.Spec)
	if spec == nil {
		return
	}
	root := ""
	for _, v := range spec.Volumes {
		if v.HostPath != nil {
			switch p := strings.TrimSuffix(v.HostPath.Path, "/"); p {
			case "", "/etc", "/root", "/var/lib/kubelet", "/etc/kubernetes", "/var/run/docker.sock", "/run/containerd/containerd.sock", "/var/run":
				root = v.HostPath.Path
			}
		}
	}
	for _, c := range append(append(spec.Containers, spec.Init...), spec.Ephemeral...) {
		cmd := strings.Join(append(c.Command, c.Args...), " ")
		if m := pipeShell.FindString(cmd); m != "" {
			h.add("hunt-kube-command", issue.High, rel, 0, id+" downloads and runs code, or opens a shell to the network: "+short(m), "save the object and the log (kubectl logs), isolate the node, then delete it")
		}
		for _, e := range c.Env {
			if e.Name == "LD_PRELOAD" && e.Value != "" {
				h.add("hunt-library-in-every-program", issue.Medium, rel, 0, id+" loads "+short(e.Value)+" into every program of "+c.Name, "check that the image really needs it")
			}
		}
		if c.Security.Privileged && (root != "" || spec.HostPID) {
			sev := issue.High
			if system {
				sev = issue.Low
			}
			h.add("hunt-kube-owns-node", sev, rel, 0, id+" is privileged and reaches the node (hostPID or "+short(root+" ")+"): whoever is in it owns the node", "if you do not know it, save it and isolate the node; else take the rights away")
			break
		}
	}
	if root != "" && !system && o.Kind != "DaemonSet" && !spec.HostPID {
		h.add("hunt-kube-node-files", issue.Medium, rel, 0, id+" mounts "+root+" of the node", "mount only the folder that is needed, read only")
	}
	if o.Kind == "Pod" && o.Metadata.Namespace == "kube-system" && len(o.Metadata.Owners) == 0 {
		h.add("hunt-kube-lone-pod", issue.Medium, rel, 0, id+" stands alone in kube-system: nothing that you deployed created it", "check who created it in the audit log")
	}
}

func podOf(raw json.RawMessage) *podSpec {
	var w struct {
		podSpec
		Template *struct {
			Spec podSpec `json:"spec"`
		} `json:"template"`
		Job *struct {
			Spec struct {
				Template struct {
					Spec podSpec `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		} `json:"jobTemplate"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &w) != nil {
		return nil
	}
	switch {
	case w.Job != nil:
		return &w.Job.Spec.Template.Spec
	case w.Template != nil:
		return &w.Template.Spec
	case len(w.Containers) > 0:
		return &w.podSpec
	}
	return nil
}
