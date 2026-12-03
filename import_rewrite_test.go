package main

import (
	"strings"
	"testing"
)

// TestValidateMigrateRewriteAcceptsWhitelist 覆盖白名单正例（与 site 插件同口径）。
func TestValidateMigrateRewriteAcceptsWhitelist(t *testing.T) {
	cases := []string{
		"location / {\n    try_files $uri $uri/ /index.html;\n}\n",
		"location = /old-path/ {\n    return 301 /new-path/;\n}\n",
		"location /news/ {\n    rewrite ^/news/(.*)$ /articles/$1.html last;\n}\n",
		"location / {\n    if (!-e $request_filename) {\n        rewrite ^/(.*)$ /index.php?$1 last;\n    }\n}\n",
		"# 注释\nlocation /x/ {\n    return 404;\n}\n",
		"location /x/ {\n    return 301 \"/a#b\";\n}\n",
	}
	for _, text := range cases {
		lines, issues := validateMigrateRewrite(text)
		if len(issues) != 0 {
			t.Fatalf("白名单正例被拒: %q\nissues=%+v", text, issues)
		}
		if len(lines) == 0 {
			t.Fatalf("白名单正例返回空行: %q", text)
		}
	}
}

// TestValidateMigrateRewriteRejectsDanger 覆盖危险指令 / 词法边界 / 结构错误的拒绝面。
func TestValidateMigrateRewriteRejectsDanger(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{"include", "location /x/ {\n    include /etc/passwd;\n}\n", "include"},
		{"proxy_pass", "location / {\n    proxy_pass http://127.0.0.1:8787;\n}\n", "proxy_pass"},
		{"root", "location / {\n    root /etc;\n}\n", "root"},
		{"absolute-path", "location /x/ {\n    return 301 /etc/passwd;\n}\n", "绝对文件系统路径"},
		{"traversal", "location /../etc/ {\n    return 404;\n}\n", "路径穿越"},
		{"compound-var", "location / {\n    rewrite ^/(.*)$ /index.php?x=${host} last;\n}\n", "${}"},
		{"hash-mid-token", "location /x/#frag {\n    return 404;\n}\n", "# 只能出现在 token 起点"},
		{"quote-mid-token", "location /x/ {\n    rewrite ^/a\"b$ /c last;\n}\n", "未加引号的 token 中出现引号"},
		{"brace-mid-token", "location ~ ^/a{2,3}$ {\n    return 404;\n}\n", "块符号"},
		{"if-arg", "location / {\n    if ($arg_x) {\n        return 404;\n    }\n}\n", "if 条件只允许"},
		{"unclosed", "location / {\n    try_files $uri =404;\n", "块未闭合"},
		{"bad-context", "rewrite ^/a /b last;\n", "不允许出现在 server 内"},
		{"bad-return", "location /x/ {\n    return 200 /ok;\n}\n", "带目标的 return 只允许"},
		{"bad-try-files", "location / {\n    try_files $uri /x =200;\n}\n", "4xx/5xx"},
		{"too-many-lines", strings.Repeat("# x\n", 101), "行超过上限"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, issues := validateMigrateRewrite(tc.text)
			if len(issues) == 0 {
				t.Fatalf("危险文本未被拒: %q", tc.text)
			}
			for _, issue := range issues {
				if strings.Contains(issue.Reason, tc.want) {
					return
				}
			}
			t.Fatalf("拒绝原因不含 %q: %+v", tc.want, issues)
		})
	}
}

// TestNormalizeRewriteTextIdempotent 验证回读比对的规范化口径（重复应用是幂等的）。
func TestNormalizeRewriteTextIdempotent(t *testing.T) {
	in := "\r\n  \r\nlocation / {   \r\n    try_files $uri $uri/ /index.html;  \r\n}\r\n\r\n"
	got := normalizeRewriteText(in)
	want := "location / {\n    try_files $uri $uri/ /index.html;\n}"
	if got != want {
		t.Fatalf("规范化结果 = %q，期望 %q", got, want)
	}
	if normalizeRewriteText(got) != got {
		t.Fatal("规范化必须幂等")
	}
}
