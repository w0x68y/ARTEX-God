package db

import (
	"reflect"
	"testing"
)

func TestWebContentDiscoveryDefaultVisibility(t *testing.T) {
	want := []string{"auto", "pentest", "worker"}
	if got := builtinSkillVisibility["web-content-discovery"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("web-content-discovery 默认可见 Agent = %v，期望 %v", got, want)
	}
}

func TestProxyToolBootstrapDefaultVisibility(t *testing.T) {
	want := []string{"auto", "pentest", "worker"}
	if got := builtinSkillVisibility["proxy-tool-bootstrap"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("proxy-tool-bootstrap 默认可见 Agent = %v，期望 %v", got, want)
	}
}
