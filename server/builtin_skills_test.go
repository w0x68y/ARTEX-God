package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/skill"
)

func TestWebContentDiscoverySkill(t *testing.T) {
	root := filepath.Join("..", "skills", "web-content-discovery")
	reg, err := skill.LoadDir(filepath.Dir(root))
	if err != nil {
		t.Fatalf("加载内置 skills: %v", err)
	}
	sk, ok := reg.Get("web-content-discovery")
	if !ok {
		t.Fatal("web-content-discovery 未注册")
	}
	if sk.Description == "" || !strings.Contains(sk.Description, "信息发现") {
		t.Fatalf("缺少供 Agent 选择 Skill 的信息发现描述：%q", sk.Description)
	}
	if filepath.Base(sk.Dir) != "web-content-discovery" {
		t.Fatalf("Skill 目录键 = %q", sk.Dir)
	}
	for _, required := range []string{
		"${SKILL_DIR}/references/top1000_file.txt",
		"${SKILL_DIR}/scripts/prepare_wordlist.py",
		"insert_assets",
		"add_task_hint",
	} {
		if !strings.Contains(sk.Instructions, required) {
			t.Errorf("Skill 说明缺少 %q", required)
		}
	}

	wordlist, err := os.ReadFile(filepath.Join(root, "references", "top1000_file.txt"))
	if err != nil {
		t.Fatalf("读取内置词表: %v", err)
	}
	const wantSHA256 = "82f38ce03c127821a03dff4f9681e8181421a211910bf622902edf53f58aafab"
	if got := fmt.Sprintf("%x", sha256.Sum256(wordlist)); got != wantSHA256 {
		t.Fatalf("原始词表哈希 = %s，期望 %s", got, wantSHA256)
	}
	if _, err := os.Stat(filepath.Join(root, "scripts", "prepare_wordlist.py")); err != nil {
		t.Fatalf("候选过滤脚本不存在: %v", err)
	}
}

func TestWebContentDiscoveryWordlistFilter(t *testing.T) {
	python, err := exec.LookPath("python")
	if err != nil {
		python, err = exec.LookPath("python3")
		if err != nil {
			t.Skip("未安装 Python，跳过过滤脚本集成测试")
		}
	}
	root := filepath.Join("..", "skills", "web-content-discovery")
	out := t.TempDir()
	statsPath := filepath.Join(out, "stats.json")
	cmd := exec.Command(
		python,
		filepath.Join(root, "scripts", "prepare_wordlist.py"),
		filepath.Join(root, "references", "top1000_file.txt"),
		filepath.Join(out, "discovery.txt"),
		"--excluded-output", filepath.Join(out, "excluded.txt"),
		"--stats-output", statsPath,
	)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("执行候选过滤器: %v\n%s", err, output)
	}

	data, err := os.ReadFile(statsPath)
	if err != nil {
		t.Fatal(err)
	}
	var stats struct {
		SourceEntries       int    `json:"source_entries"`
		DiscoveryCandidates int    `json:"discovery_candidates"`
		ExcludedTotal       int    `json:"excluded_total"`
		SourceSHA256        string `json:"source_sha256"`
	}
	if err := json.Unmarshal(data, &stats); err != nil {
		t.Fatalf("过滤统计不是有效 JSON: %v", err)
	}
	if stats.SourceEntries != 2694 || stats.DiscoveryCandidates != 2464 || stats.ExcludedTotal != 230 {
		t.Fatalf("过滤统计不符合预期：%+v", stats)
	}
	if stats.SourceSHA256 != "82f38ce03c127821a03dff4f9681e8181421a211910bf622902edf53f58aafab" {
		t.Fatalf("过滤源哈希错误：%s", stats.SourceSHA256)
	}

	data, err = os.ReadFile(filepath.Join(out, "discovery.txt"))
	if err != nil {
		t.Fatal(err)
	}
	candidates := strings.Split(strings.TrimSpace(string(data)), "\n")
	seen := make(map[string]bool, len(candidates))
	for _, candidate := range candidates {
		if seen[candidate] {
			t.Errorf("重复候选：%q", candidate)
		}
		seen[candidate] = true
		if strings.Contains(candidate, "?") {
			t.Errorf("发现候选仍包含查询或利用参数：%q", candidate)
		}
	}
	for _, required := range []string{".env", ".git/HEAD", "health", "swagger-ui.html"} {
		if !seen[required] {
			t.Errorf("只读发现候选被错误排除：%q", required)
		}
	}
	if seen["actuator/shutdown"] {
		t.Error("主动关机端点不应进入只读发现候选")
	}
}

func TestProxyToolBootstrapSkill(t *testing.T) {
	root := filepath.Join("..", "skills", "proxy-tool-bootstrap")
	reg, err := skill.LoadDir(filepath.Dir(root))
	if err != nil {
		t.Fatalf("加载内置 skills: %v", err)
	}
	sk, ok := reg.Get("proxy-tool-bootstrap")
	if !ok {
		t.Fatal("proxy-tool-bootstrap 未注册")
	}
	if filepath.Base(sk.Dir) != "proxy-tool-bootstrap" {
		t.Fatalf("Skill 目录键 = %q", sk.Dir)
	}
	for _, want := range []string{"403", "SOCKS5", "OOB"} {
		if !strings.Contains(sk.Description, want) && !strings.Contains(sk.Instructions, want) {
			t.Errorf("Skill 缺少 %q 说明", want)
		}
	}
	// 授权与取证红线必须留在指令里：改系统代理、凭据经公共代理、代理错误页当证据。
	for _, required := range []string{
		"record_fact",
		"insert_assets",
		"report_finding",
		"add_task_hint",
		"系统代理",
		"公共免费代理",
		"代理插入的页面",
		"traffic_refs",
	} {
		if !strings.Contains(sk.Instructions, required) {
			t.Errorf("Skill 说明缺少 %q", required)
		}
	}
	for _, forbidden := range []string{"pentest-blackboard", "NoSecAI"} {
		if strings.Contains(sk.Instructions, forbidden) {
			t.Errorf("Skill 不应引用源仓库残留 %q", forbidden)
		}
	}
}
