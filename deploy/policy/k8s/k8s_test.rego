package rsh.k8s_test

import data.rsh.k8s

good_deploy := {
	"apiVersion": "apps/v1", "kind": "Deployment",
	"metadata": {"name": "x", "namespace": "rsh-control"},
	"spec": {"template": {"spec": {
		"automountServiceAccountToken": false,
		"securityContext": {"runAsNonRoot": true, "seccompProfile": {"type": "RuntimeDefault"}},
		"containers": [{
			"name": "x",
			"image": "registry.example.net/rsh/x@sha256:0000000000000000000000000000000000000000000000000000000000000000",
			"securityContext": {"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}},
			"resources": {"requests": {"cpu": "1", "memory": "1Mi"}, "limits": {"cpu": "1", "memory": "1Mi"}},
			"livenessProbe": {}, "readinessProbe": {},
		}],
	}}},
}

test_good_deployment_passes if {
	count(k8s.deny) == 0 with input as good_deploy
}

test_privileged_denied if {
	bad := json.patch(good_deploy, [{"op": "add", "path": "/spec/template/spec/containers/0/securityContext/privileged", "value": true}])
	some m in k8s.deny with input as bad
	contains(m, "privileged")
}

test_tag_denied if {
	bad := json.patch(good_deploy, [{"op": "replace", "path": "/spec/template/spec/containers/0/image", "value": "nginx:latest"}])
	some m in k8s.deny with input as bad
	contains(m, "not pinned")
}

test_literal_secret_env_denied if {
	bad := json.patch(good_deploy, [{"op": "add", "path": "/spec/template/spec/containers/0/env", "value": [{"name": "DB_PASSWORD", "value": "hunter2"}]}])
	some m in k8s.deny with input as bad
	contains(m, "literal secret")
}

test_secret_object_denied if {
	some m in k8s.deny with input as {"kind": "Secret", "metadata": {"name": "s", "namespace": "n"}, "stringData": {"k": "v"}}
	contains(m, "ExternalSecret")
}

test_unencrypted_claim_denied if {
	some m in k8s.deny with input as {"kind": "PersistentVolumeClaim", "metadata": {"name": "p", "namespace": "n"}, "spec": {"storageClassName": "standard"}}
	contains(m, "storage class")
}

test_public_lb_denied if {
	some m in k8s.deny with input as {"kind": "Service", "metadata": {"name": "s", "namespace": "n"}, "spec": {"type": "LoadBalancer", "loadBalancerIP": "203.0.113.9"}}
	contains(m, "internal")
}

test_open_egress_denied if {
	np := {"kind": "NetworkPolicy", "metadata": {"name": "n", "namespace": "rsh-workers"}, "spec": {"egress": [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}]}}
	some m in k8s.deny with input as np
	contains(m, "0.0.0.0/0")
}
