package server

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
)

type webBasicAuthCredentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// loadWebBasicAuth 在未提供凭据文件时保持关闭；存在文件则强制要求完整凭据。
func loadWebBasicAuth(path string) (*webBasicAuthCredentials, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("读取 Web Basic Auth 凭据失败: %w", err)
	}
	var creds webBasicAuthCredentials
	if err := json.Unmarshal(data, &creds); err != nil {
		return nil, fmt.Errorf("解析 Web Basic Auth 凭据失败: %w", err)
	}
	if strings.TrimSpace(creds.Username) == "" || creds.Password == "" {
		return nil, fmt.Errorf("Web Basic Auth 的 username/password 不能为空")
	}
	return &creds, nil
}

// webBasicAuth 仅保护页面与静态资源；/api/* 继续使用 ARTEX 自身的 JWT 鉴权。
func (s *Server) webBasicAuth(next http.Handler) http.Handler {
	if s.webAuth == nil {
		return next
	}
	expectedUser := []byte(s.webAuth.Username)
	expectedPass := []byte(s.webAuth.Password)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		user, pass, ok := r.BasicAuth()
		if !ok || subtle.ConstantTimeCompare([]byte(user), expectedUser) != 1 ||
			subtle.ConstantTimeCompare([]byte(pass), expectedPass) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="ARTEX", charset="UTF-8"`)
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
