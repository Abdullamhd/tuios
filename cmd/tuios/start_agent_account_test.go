package main

import "testing"

func TestStartAgentSendsTheAccount(t *testing.T) {
	if got := startAgentParams(startAgentOptions{agent: "claude", account: "a77x86"}, "")["account"]; got != "a77x86" {
		t.Errorf("params account = %v, want a77x86", got)
	}
	if _, ok := startAgentParams(startAgentOptions{agent: "claude"}, "")["account"]; ok {
		t.Error("an empty --account was sent")
	}
}
