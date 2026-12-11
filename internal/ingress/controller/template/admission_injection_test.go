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

package template

import (
	"os"
	"strings"
	"testing"

	jsoniter "github.com/json-iterator/go"

	"k8s.io/ingress-nginx/internal/ingress/controller/config"
	"k8s.io/ingress-nginx/internal/nginx"
	"k8s.io/ingress-nginx/pkg/apis/ingress"
)

// injectedDirective is the payload used for CVE-2025-1097 / CVE-2025-1098: it tries to close
// the current directive and block and start a new main-context directive on its own line.
const injectedDirective = "x;\n}\n}\nssl_engine /proc/self/fd/9;\nhttp {\nserver {\nlocation /y {"

func TestBuildMirrorLocationsQuotesInjectedSource(t *testing.T) {
	locs := []*ingress.Location{{}}
	locs[0].Mirror.Source = "/_mirror-" + injectedDirective
	locs[0].Mirror.Host = "example.com"
	locs[0].Mirror.Target = "https://mirror.example.com/$request_uri"

	out := buildMirrorLocations(locs)

	if strings.Contains(out, "\nssl_engine") {
		t.Fatalf("mirror source was written unquoted into the configuration:\n%s", out)
	}
	if !strings.Contains(out, `location = "/_mirror-x;\n}\n}\nssl_engine /proc/self/fd/9;\nhttp {\nserver {\nlocation /y {" {`) {
		t.Fatalf("mirror source was not quoted:\n%s", out)
	}
}

func TestTemplateQuotesAdmissionControlledValues(t *testing.T) {
	data, err := os.ReadFile("../../../../test/data/config.json")
	if err != nil {
		t.Fatalf("unexpected error reading json file: %v", err)
	}
	var dat config.TemplateConfig
	if err := jsoniter.ConfigCompatibleWithStandardLibrary.Unmarshal(data, &dat); err != nil {
		t.Fatalf("unexpected error unmarshalling json: %v", err)
	}
	if dat.ListenPorts == nil {
		dat.ListenPorts = &config.ListenPorts{}
	}
	dat.Cfg.DefaultSSLCertificate = &ingress.SSLCert{}

	server := dat.Servers[1]
	server.CertificateAuth.MatchCN = "CN=" + injectedDirective
	server.Locations[0].Mirror.Source = "/_mirror-" + injectedDirective
	server.Locations[0].Mirror.Host = "example.com"
	server.Locations[0].Mirror.Target = "https://mirror.example.com"

	ngxTpl, err := NewTemplate(nginx.TemplatePath)
	if err != nil {
		t.Fatalf("invalid NGINX template: %v", err)
	}
	rt, err := ngxTpl.Write(&dat)
	if err != nil {
		t.Fatalf("invalid NGINX template: %v", err)
	}

	conf := string(rt)
	if strings.Contains(conf, "\nssl_engine") {
		t.Fatalf("auth-tls-match-cn or mirror source was written unquoted into the configuration")
	}
	if !strings.Contains(conf, `if ( $ssl_client_s_dn !~ "CN=x;\n}`) {
		t.Errorf("auth-tls-match-cn was not quoted")
	}
	if !strings.Contains(conf, `mirror "/_mirror-x;\n}`) {
		t.Errorf("mirror directive was not quoted")
	}
}
