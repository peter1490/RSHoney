# Project rules over rendered Kubernetes manifests (kustomize build output).
# conftest test --policy deploy/policy/k8s --namespace rsh.k8s <render.yaml>
package rsh.k8s

workload_kinds := {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod", "ReplicaSet"}

pod_spec := input.spec.template.spec if input.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet"}

pod_spec := input.spec.jobTemplate.spec.template.spec if input.kind == "CronJob"

pod_spec := input.spec if input.kind == "Pod"

containers contains c if {
	some c in pod_spec.containers
}

containers contains c if {
	some c in pod_spec.initContainers
}

name := sprintf("%s %s/%s", [input.kind, object.get(input.metadata, "namespace", "-"), input.metadata.name])

# --- no privileged pod -------------------------------------------------------
deny contains sprintf("%s: privileged container %s", [name, c.name]) if {
	some c in containers
	c.securityContext.privileged == true
}

deny contains sprintf("%s: host namespaces are forbidden", [name]) if {
	some f in ["hostNetwork", "hostPID", "hostIPC"]
	pod_spec[f] == true
}

deny contains sprintf("%s: container %s must set allowPrivilegeEscalation: false", [name, c.name]) if {
	some c in containers
	not c.securityContext.allowPrivilegeEscalation == false
}

deny contains sprintf("%s: container %s must drop ALL capabilities", [name, c.name]) if {
	some c in containers
	not "ALL" in object.get(object.get(c, "securityContext", {}), ["capabilities", "drop"], [])
}

deny contains sprintf("%s: container %s must add no capability", [name, c.name]) if {
	some c in containers
	count(object.get(object.get(c, "securityContext", {}), ["capabilities", "add"], [])) > 0
}

deny contains sprintf("%s: container %s needs a read-only root filesystem", [name, c.name]) if {
	some c in containers
	not c.securityContext.readOnlyRootFilesystem == true
}

deny contains sprintf("%s: pod must run as non-root with the RuntimeDefault seccomp profile", [name]) if {
	pod_spec
	not pod_spec.securityContext.runAsNonRoot == true
}

deny contains sprintf("%s: pod must use the RuntimeDefault seccomp profile", [name]) if {
	pod_spec
	not pod_spec.securityContext.seccompProfile.type == "RuntimeDefault"
}

deny contains sprintf("%s: service account token must not be mounted", [name]) if {
	pod_spec
	not pod_spec.automountServiceAccountToken == false
}

deny contains sprintf("%s: service account must not automount its token", [name]) if {
	input.kind == "ServiceAccount"
	not input.automountServiceAccountToken == false
}

deny contains sprintf("%s: container %s needs CPU and memory requests and limits", [name, c.name]) if {
	some c in containers
	some k in ["requests", "limits"]
	some r in ["cpu", "memory"]
	not c.resources[k][r]
}

deny contains sprintf("%s: container %s needs liveness and readiness probes", [name, c.name]) if {
	input.kind == "Deployment"
	some c in pod_spec.containers
	some p in ["livenessProbe", "readinessProbe"]
	not c[p]
}

# --- no unpinned image (everywhere, including operator resources) ------------
images contains v if {
	walk(input, [path, v])
	count(path) > 0
	path[count(path) - 1] in {"image", "imageName"}
	is_string(v)
}

deny contains sprintf("%s: image %s is not pinned by digest", [name, img]) if {
	some img in images
	not regex.match(`@sha256:[0-9a-f]{64}$`, img)
}

# --- no secret literal ----------------------------------------------------------
deny contains sprintf("%s: Secrets are never committed; use an ExternalSecret", [name]) if {
	input.kind == "Secret"
}

deny contains sprintf("%s: environment variable %s holds a literal secret", [name, e.name]) if {
	some c in containers
	some e in c.env
	regex.match(`(?i)(pass|secret|token|private|credential|api_?key)`, e.name)
	not endswith(e.name, "_FILE")
	e.value
}

deny contains sprintf("%s: private key material in a manifest", [name]) if {
	walk(input, [_, v])
	is_string(v)
	contains(v, "PRIVATE KEY-----")
}

# --- no unencrypted volume ------------------------------------------------------
encrypted_class := "rsh-encrypted"

deny contains sprintf("%s: volume claim uses storage class %v, not %s", [name, sc, encrypted_class]) if {
	walk(input, [path, v])
	count(path) > 0
	path[count(path) - 1] in {"storageClassName", "storageClass"}
	sc := v
	sc != encrypted_class
}

deny contains sprintf("%s: volume claim without an explicit storage class", [name]) if {
	input.kind == "PersistentVolumeClaim"
	not input.spec.storageClassName
}

deny contains sprintf("%s: storage class %s must encrypt volumes", [name, input.metadata.name]) if {
	input.kind == "StorageClass"
	not input.parameters.encrypted == "true"
}

deny contains sprintf("%s: hostPath volumes are forbidden", [name]) if {
	some v in pod_spec.volumes
	v.hostPath
}

# --- no public management port, no open egress ---------------------------------
private_ip(ip) if net.cidr_contains("10.0.0.0/8", ip)

private_ip(ip) if net.cidr_contains("172.16.0.0/12", ip)

private_ip(ip) if net.cidr_contains("192.168.0.0/16", ip)

deny contains sprintf("%s: NodePort services are forbidden", [name]) if {
	input.kind == "Service"
	input.spec.type == "NodePort"
}

deny contains sprintf("%s: load balancers must be internal with a private address", [name]) if {
	input.kind == "Service"
	input.spec.type == "LoadBalancer"
	not private_ip(input.spec.loadBalancerIP)
}

deny contains sprintf("%s: the gateway's load balancer must be internal with a private address", [name]) if {
	input.kind == "EnvoyProxy"
	svc := input.spec.provider.kubernetes.envoyService
	svc.type == "LoadBalancer"
	not private_ip(svc.loadBalancerIP)
}

deny contains sprintf("%s: NetworkPolicy egress to %s (no 0.0.0.0/0 egress in Z3; only the fetch egress host has it)", [name, cidr]) if {
	input.kind == "NetworkPolicy"
	some rule in input.spec.egress
	some peer in rule.to
	cidr := peer.ipBlock.cidr
	cidr in {"0.0.0.0/0", "::/0"}
}

deny contains sprintf("%s: namespace must enforce the restricted Pod Security level", [name]) if {
	input.kind == "Namespace"
	not input.metadata.labels["pod-security.kubernetes.io/enforce"] == "restricted"
}
