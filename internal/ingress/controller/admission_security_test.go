/*
Copyright 2025 The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	networking "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"k8s.io/ingress-nginx/internal/ingress/metric"
	"k8s.io/ingress-nginx/pkg/apis/ingress"
	"k8s.io/ingress-nginx/pkg/util/file"
)

type recordingNginxCommand struct {
	tested *bool
}

func (recordingNginxCommand) ExecCommand(_ ...string) *exec.Cmd {
	return nil
}

func (c recordingNginxCommand) Test(_ string) ([]byte, error) {
	*c.tested = true
	return nil, nil
}

func newAdmissionTestController(t *testing.T, tested *bool) *NGINXController {
	if err := file.CreateRequiredDirectories(); err != nil {
		t.Fatal(err)
	}
	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)
	if err := os.MkdirAll(filepath.Join(tmpDir, "nginx"), 0o700); err != nil {
		t.Fatal(err)
	}
	n := newNGINXController(t)
	n.metricCollector = metric.DummyCollector{}
	n.t = fakeTemplate{}
	n.store = &fakeIngressStore{ingresses: []*ingress.Ingress{}}
	n.command = recordingNginxCommand{tested: tested}
	return n
}

func newAdmissionTestIngress(name, namespace string, uid types.UID) *networking.Ingress {
	return &networking.Ingress{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   namespace,
			UID:         uid,
			Annotations: map[string]string{"kubernetes.io/ingress.class": "nginx"},
		},
		Spec: networking.IngressSpec{
			Rules: []networking.IngressRule{{Host: "example.com"}},
		},
	}
}

// CVE-2025-1974: the admission path must never run `nginx -t` on a configuration built
// from an AdmissionReview, since anyone reaching the webhook controls its content.
func TestCheckIngressDoesNotRunNginxTest(t *testing.T) {
	tested := false
	n := newAdmissionTestController(t, &tested)

	ing := newAdmissionTestIngress("test-ingress", "user-namespace", "c89a5111-b2e9-4af8-be19-c2a4a924c256")
	if err := n.CheckIngress(ing); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tested {
		t.Fatal("CheckIngress ran nginx -t on admission input")
	}
}

// CVE-2025-1098: metadata.uid, namespace and name of an AdmissionReview object are chosen by
// the caller and end up in mirror locations and rate limit zone names.
func TestCheckIngressRejectsInjectedMetadata(t *testing.T) {
	tested := false
	n := newAdmissionTestController(t, &tested)

	payload := "x;\n}\n}\nssl_engine /proc/self/fd/9;\nhttp {\nserver {\nlocation /y {"
	validUID := types.UID("c89a5111-b2e9-4af8-be19-c2a4a924c256")

	tests := map[string]*networking.Ingress{
		"uid":       newAdmissionTestIngress("test-ingress", "user-namespace", types.UID(payload)),
		"non-uuid":  newAdmissionTestIngress("test-ingress", "user-namespace", "not-a-uid"),
		"name":      newAdmissionTestIngress("test-ingress"+payload, "user-namespace", validUID),
		"namespace": newAdmissionTestIngress("test-ingress", "user-namespace"+payload, validUID),
	}
	for name, ing := range tests {
		t.Run(name, func(t *testing.T) {
			if err := n.CheckIngress(ing); err == nil {
				t.Fatal("expected CheckIngress to reject the ingress metadata")
			}
		})
	}
}
