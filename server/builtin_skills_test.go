package server

import (
	"crypto/sha256"
	"fmt"
	"os"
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
