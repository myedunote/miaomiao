package handler

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"miaomiaowu/internal/auth"

	"github.com/MMWOrg/mmwX-plugins/proxyparser"
	"github.com/MMWOrg/mmwX-plugins/proxyparser/substore"
)

func TestParseAndRoundTripCNSURI(t *testing.T) {
	uri := "cns://secret@127.0.0.1:23333?key=Meng&flag=httpUDP&udp=1&host=camouflage.example#CNS-Node"
	node, err := ParseProxyURL(uri)
	if err != nil {
		t.Fatalf("ParseProxyURL(cns) 失败: %v", err)
	}
	if node["type"] != "cns" || node["name"] != "CNS-Node" || node["server"] != "127.0.0.1" || node["port"] != 23333 {
		t.Fatalf("基础字段不匹配: %#v", node)
	}
	if node["password"] != "secret" || node["key"] != "Meng" || node["flag"] != "httpUDP" || node["udp"] != true {
		t.Fatalf("协议字段不匹配: %#v", node)
	}
	headers, ok := node["headers"].(map[string]any)
	if !ok || headers["Host"] != "camouflage.example" {
		t.Fatalf("headers 字段不匹配: %#v", node["headers"])
	}

	encoded, err := encodeCNSURI(node)
	if err != nil {
		t.Fatalf("encodeCNSURI 失败: %v", err)
	}
	back, err := ParseProxyURL(encoded)
	if err != nil {
		t.Fatalf("往返解析 cns URI 失败 (%s): %v", encoded, err)
	}
	if back["server"] != node["server"] || back["port"] != node["port"] || back["password"] != node["password"] || back["key"] != node["key"] || back["flag"] != node["flag"] || back["udp"] != node["udp"] {
		t.Fatalf("往返结果不一致: orig=%#v back=%#v", node, back)
	}
}

func TestParseAndRoundTripTsubasaStandardURI(t *testing.T) {
	uri := "tsubasa://p%40ss@1.2.3.4:443?transport=tcp&obfs=tls&sni=www.bing.com#Tokyo"
	node, err := ParseProxyURL(uri)
	if err != nil {
		t.Fatalf("ParseProxyURL(tsubasa) 失败: %v", err)
	}
	if node["type"] != "tsubasa" || node["name"] != "Tokyo" || node["server"] != "1.2.3.4" || node["port"] != 443 {
		t.Fatalf("基础字段不匹配: %#v", node)
	}
	if node["password"] != "p@ss" || node["transport"] != "tcp" || node["obfs"] != true || node["obfs-prefix"] != "tls" || node["sni"] != "www.bing.com" {
		t.Fatalf("协议字段不匹配: %#v", node)
	}

	encoded, err := encodeTsubasaURI(node)
	if err != nil {
		t.Fatalf("encodeTsubasaURI 失败: %v", err)
	}
	back, err := ParseProxyURL(encoded)
	if err != nil {
		t.Fatalf("往返解析 tsubasa URI 失败 (%s): %v", encoded, err)
	}
	if back["password"] != "p@ss" || back["transport"] != "tcp" || back["obfs"] != true || back["sni"] != "www.bing.com" {
		t.Fatalf("往返结果不一致: %#v", back)
	}
}

func TestParseAndRoundTripTsubasaImportV1URI(t *testing.T) {
	rawJSON := `{"v":1,"name":"tsubasa-jp","servers":["203.0.113.10:30000"],"password":"my-secret","fec":true,"obfs":true,"paths":4,"portRange":"30000-50000","portHopSeconds":30}`
	uri := "tsubasa://import/v1/" + base64.RawURLEncoding.EncodeToString([]byte(rawJSON))

	node, err := ParseProxyURL(uri)
	if err != nil {
		t.Fatalf("ParseProxyURL(tsubasa import/v1) 失败: %v", err)
	}
	if node["type"] != "tsubasa" || node["name"] != "tsubasa-jp" || node["server"] != "203.0.113.10" || node["port"] != 30000 {
		t.Fatalf("基础字段不匹配: %#v", node)
	}
	if node["password"] != "my-secret" || node["fec"] != true || node["obfs"] != true || node["paths"] != 4 || node["port-range"] != "30000-50000" || node["port-hop"] != 30 {
		t.Fatalf("import/v1 字段不匹配: %#v", node)
	}

	encoded, err := encodeTsubasaURI(node)
	if err != nil {
		t.Fatalf("encodeTsubasaURI(import/v1) 失败: %v", err)
	}
	if !strings.HasPrefix(encoded, "tsubasa://import/v1/") {
		t.Fatalf("含跳跃参数的节点应导出为 tsubasa://import/v1/，got=%s", encoded)
	}
	back, err := ParseProxyURL(encoded)
	if err != nil {
		t.Fatalf("往返解析 import/v1 失败: %v", err)
	}
	if back["port-range"] != "30000-50000" || back["port-hop"] != 30 || back["paths"] != 4 || back["fec"] != true {
		t.Fatalf("import/v1 往返不一致: %#v", back)
	}
}

// install.sh 导出的 YAML 节点用 mihomo 的 port-hop 字段名；导出给 NekoBox 时必须映射为 portHopSeconds。
func TestEncodeTsubasaURIMihomoYAMLPortHop(t *testing.T) {
	node := map[string]any{
		"name": "tsubasa", "type": "tsubasa", "server": "203.0.113.10", "port": 30000,
		"password": "pw", "udp": true, "fec": true, "obfs": true, "paths": 4,
		"port-range": "30000-30063", "port-hop": 30,
	}
	encoded, err := encodeTsubasaURI(node)
	if err != nil {
		t.Fatalf("encodeTsubasaURI 失败: %v", err)
	}
	if !strings.HasPrefix(encoded, "tsubasa://import/v1/") {
		t.Fatalf("期望 import/v1，got=%s", encoded)
	}
	raw, err := decodeBase64Flexible(strings.TrimPrefix(encoded, "tsubasa://import/v1/"))
	if err != nil {
		t.Fatalf("解码 import/v1 失败: %v", err)
	}
	var payload tsubasaImportV1Payload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("解析 import/v1 JSON 失败: %v (%s)", err, raw)
	}
	if payload.PortHopSeconds != 30 || payload.PortRange != "30000-30063" || payload.Paths != 4 || payload.FEC == nil || !*payload.FEC || payload.Obfs == nil || !*payload.Obfs {
		t.Fatalf("import/v1 载荷不完整: %s", raw)
	}
}

// cns:// 多 header 必须按 NekoBox HttpPatch.parseHeaders 能识别的 "Key: Value" 行文本编码，同时仍能解析 JSON 旧格式。
func TestEncodeCNSHeadersLineFormat(t *testing.T) {
	node := map[string]any{
		"name": "cns", "type": "cns", "server": "203.0.113.10", "port": 23333,
		"password": "pw", "key": "Meng", "flag": "httpUDP", "udp": true,
		"headers": map[string]any{"Host": "m.baidu.com", "X-Alpha": "1"},
	}
	encoded, err := encodeCNSURI(node)
	if err != nil {
		t.Fatalf("encodeCNSURI 失败: %v", err)
	}
	u, err := url.Parse(encoded)
	if err != nil {
		t.Fatalf("解析编码结果失败: %v", err)
	}
	rawHeaders := u.Query().Get("headers")
	if rawHeaders != "Host: m.baidu.com\nX-Alpha: 1" {
		t.Fatalf("headers 应为按行文本，got=%q (uri=%s)", rawHeaders, encoded)
	}
	back, err := ParseProxyURL(encoded)
	if err != nil {
		t.Fatalf("往返解析失败 (%s): %v", encoded, err)
	}
	headers := back["headers"].(map[string]any)
	if headers["Host"] != "m.baidu.com" || headers["X-Alpha"] != "1" {
		t.Fatalf("headers 往返不一致: %#v", headers)
	}

	legacy := "cns://pw@203.0.113.10:23333?headers=" + url.QueryEscape(`{"Host":"m.baidu.com","X-Alpha":"1"}`)
	legacyNode, err := ParseProxyURL(legacy)
	if err != nil {
		t.Fatalf("旧 JSON headers 解析失败: %v", err)
	}
	legacyHeaders := legacyNode["headers"].(map[string]any)
	if legacyHeaders["Host"] != "m.baidu.com" || legacyHeaders["X-Alpha"] != "1" {
		t.Fatalf("旧 JSON headers 解析结果不对: %#v", legacyHeaders)
	}
}

// NekoBox 的 ?t=auto 必须走 base64 URI 列表，cns:// 与 tsubasa://import/v1/ 均按其解析器能识别的格式输出。
func TestNekoBoxAutoSubscriptionOutput(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/clash/subscribe?t=auto", nil)
	req.Header.Set("User-Agent", "NekoBox/Android/1.4.2 (Prefer ClashMeta Format)")
	if got := resolveClientType(req); got != "v2ray" {
		t.Fatalf("NekoBox UA 应识别为 v2ray，got=%q", got)
	}

	proxies := []substore.Proxy{
		{"name": "cns", "type": "cns", "server": "203.0.113.10", "port": 23333, "password": "pw", "key": "Meng", "flag": "httpUDP", "udp": true, "headers": map[string]any{"Host": "m.baidu.com"}},
		{"name": "tsubasa", "type": "tsubasa", "server": "203.0.113.10", "port": 30000, "password": "pw2", "fec": true, "obfs": true, "paths": 4, "port-range": "30000-30063", "port-hop": 30},
	}
	out, handled, err := produceURISubscriptionWithCustomProtocols(proxies, "v2ray", &substore.ProduceOptions{})
	if err != nil || !handled {
		t.Fatalf("produce v2ray 失败: handled=%v err=%v", handled, err)
	}
	decoded, err := base64.StdEncoding.DecodeString(out)
	if err != nil {
		t.Fatalf("v2ray 输出不是有效 base64: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(decoded)), "\n")
	if len(lines) != 2 {
		t.Fatalf("期望 2 行 URI，got=%d: %s", len(lines), decoded)
	}
	if !strings.HasPrefix(lines[0], "cns://") || !strings.Contains(lines[0], "host=m.baidu.com") {
		t.Fatalf("cns URI 不符合预期: %s", lines[0])
	}
	if !strings.HasPrefix(lines[1], "tsubasa://import/v1/") {
		t.Fatalf("tsubasa URI 必须是 NekoBox 支持的 import/v1: %s", lines[1])
	}
	raw, err := decodeBase64Flexible(strings.TrimPrefix(lines[1], "tsubasa://import/v1/"))
	if err != nil {
		t.Fatalf("解码 tsubasa import/v1 失败: %v", err)
	}
	var payload tsubasaImportV1Payload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("解析 tsubasa import/v1 JSON 失败: %v (%s)", err, raw)
	}
	if payload.PortRange != "30000-30063" || payload.PortHopSeconds != 30 || payload.Paths != 4 {
		t.Fatalf("tsubasa import/v1 缺少跳跃参数: %s", raw)
	}
}

func TestParseTsubasaInvalidURI(t *testing.T) {
	cases := []string{
		"tsubasa://p@h:443?transport=quic#bad",
		"tsubasa://p@h:443?look=quic#missing-sni",
		"tsubasa://p@h:443?look=quic&sni=a.example&obfs=tls#conflict",
		"tsubasa://p@h:443?transport=tcp&via=relay#tcp-via",
	}
	for _, c := range cases {
		if _, err := ParseProxyURL(c); err == nil {
			t.Errorf("非法 tsubasa URI 应报错: %s", c)
		}
	}
}

func TestMixedSubscriptionWithCNSAndTsubasa(t *testing.T) {
	plain := strings.Join([]string{
		"cns://pw@10.0.0.1:23333?udp=1&host=cdn.example#CNS1",
		"tsubasa://tpass@10.0.0.2:15300?look=quic&sni=www.example.org#TS1",
		"ss://YWVzLTEyOC1nY206dGVzdA@1.2.3.4:8388#SS1",
	}, "\n")

	for _, tc := range []struct {
		name string
		body string
	}{
		{"plain", plain},
		{"base64", base64.StdEncoding.EncodeToString([]byte(plain))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodes, kind, _, err := preprocessSubscription([]byte(tc.body))
			if err != nil {
				t.Fatalf("preprocessSubscription 失败: %v", err)
			}
			if kind != proxyparser.ContentURIList {
				t.Fatalf("期望 ContentURIList，got=%v", kind)
			}
			if len(nodes) != 3 {
				t.Fatalf("期望 3 个节点，got=%d (%#v)", len(nodes), nodes)
			}
			if nodes[0]["type"] != "cns" || nodes[1]["type"] != "tsubasa" || nodes[2]["type"] != "ss" {
				t.Fatalf("节点类型顺序不对: %v, %v, %v", nodes[0]["type"], nodes[1]["type"], nodes[2]["type"])
			}

			subProxies := make([]substore.Proxy, 0, len(nodes))
			for _, n := range nodes {
				subProxies = append(subProxies, substore.Proxy(n))
			}

			uriOut, handled, err := produceURISubscriptionWithCustomProtocols(subProxies, "uri", &substore.ProduceOptions{})
			if err != nil || !handled {
				t.Fatalf("produce uri 失败: handled=%v err=%v", handled, err)
			}
			if !strings.Contains(uriOut, "cns://") || !strings.Contains(uriOut, "tsubasa://") || !strings.Contains(uriOut, "ss://") {
				t.Fatalf("uri 输出缺少协议: %s", uriOut)
			}

			v2Out, handled, err := produceURISubscriptionWithCustomProtocols(subProxies, "v2ray", &substore.ProduceOptions{})
			if err != nil || !handled {
				t.Fatalf("produce v2ray 失败: handled=%v err=%v", handled, err)
			}
			decoded, err := base64.StdEncoding.DecodeString(v2Out)
			if err != nil {
				t.Fatalf("v2ray 输出不是有效 base64: %v", err)
			}
			if string(decoded) != uriOut {
				t.Fatalf("v2ray 解码后与 uri 不一致:\ngot:  %s\nwant: %s", string(decoded), uriOut)
			}
		})
	}
}

func TestParseWrappedLabeledAndLenientCustomURIs(t *testing.T) {
	rawJSON := `{"v":1,"name":"ts-wrap","servers":["203.0.113.10:30000-30063"],"password":"pw1","fec":"true","obfs":true,"paths":"4","portHopSeconds":"30","extra":{"transport":"udp","sni":"example.com"}}`
	b64 := base64.RawURLEncoding.EncodeToString([]byte(rawJSON))
	mid := len(b64) / 2
	// 模拟终端复制折行、带标题/前缀、BOM 与特殊字符 fragment
	pasted := strings.Join([]string{
		"=== 导入链接（NekoBox-Tsubasa / 喵喵屋 通用，含密码请勿外发）===",
		"\uFEFFTsubasa: tsubasa://import/v1/" + b64[:mid],
		b64[mid:],
		"- cns://p@ss@203.0.113.10:23333?key=Meng&flag=httpUDP&udp=1&host=m.baidu.com#香港 100%",
		"CNS 备用: cns://203.0.113.11?key=Host#默认端口",
		"tsubasa://pw2@203.0.113.12:40000-40100?obfs=true&port-hop=25#标准带范围",
	}, "\n")

	nodes, err := ParseV2raySubscription(pasted)
	if err != nil {
		t.Fatalf("ParseV2raySubscription 失败: %v", err)
	}
	if len(nodes) != 4 {
		t.Fatalf("期望 4 个节点，got=%d (%#v)", len(nodes), nodes)
	}
	if nodes[0]["type"] != "tsubasa" || nodes[0]["port"] != 30000 || nodes[0]["port-range"] != "30000-30063" || nodes[0]["port-hop"] != 30 || nodes[0]["paths"] != 4 {
		t.Fatalf("折行 import/v1 解析异常: %#v", nodes[0])
	}
	if nodes[1]["type"] != "cns" || nodes[1]["password"] != "p@ss" || nodes[1]["name"] != "香港 100%" {
		t.Fatalf("含特殊字符 cns 解析异常: %#v", nodes[1])
	}
	if nodes[2]["type"] != "cns" || nodes[2]["server"] != "203.0.113.11" || nodes[2]["port"] != defaultCNSPort {
		t.Fatalf("省略端口 cns 解析异常: %#v", nodes[2])
	}
	if nodes[3]["type"] != "tsubasa" || nodes[3]["port"] != 40000 || nodes[3]["port-range"] != "40000-40100" || nodes[3]["obfs"] != true || nodes[3]["port-hop"] != 25 {
		t.Fatalf("标准 obfs=true + 范围端口 tsubasa 解析异常: %#v", nodes[3])
	}
}

func TestHandleParseURIsEndpointCNSAndTsubasa(t *testing.T) {
	rawJSON := `{"v":1,"name":"ts-http","servers":["203.0.113.10:30000"],"password":"secret","fec":true,"obfs":false,"paths":4,"portRange":"30000-30063","portHopSeconds":30}`
	uriTsubasa := "tsubasa://import/v1/" + base64.RawURLEncoding.EncodeToString([]byte(rawJSON))
	uriCNS := "cns://pw@203.0.113.10:23333?key=Meng&flag=httpUDP&udp=1&host=m.baidu.com#cns-http"

	body, _ := json.Marshal(map[string]any{
		"content": uriTsubasa + "\n" + uriCNS,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/admin/nodes/parse-uris", bytes.NewReader(body))
	req = req.WithContext(auth.ContextWithUsername(req.Context(), "admin"))
	rec := httptest.NewRecorder()

	h := &nodesHandler{}
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/admin/nodes/parse-uris 状态码异常: got=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Proxies []map[string]any `json:"proxies"`
		Count   int              `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应 JSON 失败: %v", err)
	}
	if resp.Count != 2 || len(resp.Proxies) != 2 {
		t.Fatalf("期望 2 个节点，got=%d (%#v)", resp.Count, resp.Proxies)
	}
	if resp.Proxies[0]["type"] != "tsubasa" || resp.Proxies[1]["type"] != "cns" {
		t.Fatalf("节点类型不匹配: %#v", resp.Proxies)
	}
}

func TestParsePastedCustomLinks(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"name":"翼","servers":["example.org:443"]}`))
	for _, content := range []string{
		"[CNS] cns://pw@example.org:23333#CNS\n[翼](tsubasa://import/v1/" + payload + ")",
		"cns\\://pw@example.org:23333#CNS\ntsubasa\\://import/v1/" + payload,
	} {
		nodes, err := ParseV2raySubscription(content)
		if err != nil || len(nodes) != 2 || nodes[0]["name"] != "CNS" || nodes[1]["name"] != "翼" {
			t.Errorf("粘贴分享链接: nodes=%v err=%v", nodes, err)
		}
	}
}

// 实际经过鉴权、静态文件检查和格式转换，防止有效节点在到达 URI 编码器前被丢弃。
func TestNekoBoxAutoSubscriptionHTTP(t *testing.T) {
	f := newSubFetchFixture(t)
	path := filepath.Join(f.shortLink.subscriptionHandler.baseDir, "alice.yaml")
	const config = `proxies:
  - {name: CNS, type: cns, server: example.org, port: 23333, password: "p@ss"}
  - {name: 翼, type: tsubasa, server: example.org, port: 443, transport: tcp, sni: example.org}
  - {name: 跳跃, type: tsubasa, server: example.org, portRange: "30000-30063"}
  - {name: 多地址, type: tsubasa, servers: ["example.org:444", "[2001:db8::1]:445"]}
`
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	const ua = "NekoBox/Android/1.4.2 (Prefer ClashMeta Format)"
	for _, tc := range []struct {
		handler    http.Handler
		target, ua string
	}{
		{f.subEndpoint, "/api/clash/subscribe?filename=alice.yaml&t=auto&token=" + f.token, ua},
		{f.shortLink, "/" + f.shortCode + "?t=auto", ua},
		{f.shortLink, "/" + f.shortCode + "?t=nekobox", "custom"},
	} {
		r := httptest.NewRequest(http.MethodGet, tc.target, nil)
		r.Header.Set("User-Agent", tc.ua)
		w := httptest.NewRecorder()
		tc.handler.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("订阅请求失败: %d %s", w.Code, w.Body.String())
		}
		raw, err := base64.StdEncoding.DecodeString(w.Body.String())
		lines := strings.Split(string(raw), "\n")
		if err != nil || len(lines) != 4 || !strings.HasPrefix(lines[0], "cns://") {
			t.Fatalf("订阅缺少节点: %s err=%v", raw, err)
		}
		for i, server := range []string{"example.org:443", "example.org:30000", "example.org:444"} {
			payload, ok := strings.CutPrefix(lines[i+1], "tsubasa://import/v1/")
			data, err := base64.RawURLEncoding.DecodeString(payload)
			var node tsubasaImportV1Payload
			if !ok || err != nil || json.Unmarshal(data, &node) != nil || len(node.Servers) == 0 || node.Servers[0] != server {
				t.Fatalf("不兼容 NekoBox 的 Tsubasa 链接: %s", lines[i+1])
			}
		}
		if tc.ua == ua && !strings.Contains(w.Header().Get("Vary"), "User-Agent") {
			t.Error("Auto 订阅应随客户端 UA 变化")
		}
	}
}

// NekoBox ?t=auto 对任意形态的 tsubasa 节点（极简 YAML、仅 port-range 无 port、或带 transport/sni）都必须输出 import/v1。
func TestNekoBoxAutoSubscriptionAlwaysEmitsImportV1ForTsubasa(t *testing.T) {
	yamlData := []byte(`proxies:
  - name: cns-1
    type: cns
    server: 203.0.113.10
    port: 23333
    password: pw
    key: Meng
    flag: httpUDP
    udp: true
    headers:
      Host: m.baidu.com
  - name: ts-minimal
    type: tsubasa
    server: 203.0.113.10
    port: 15300
    password: pw1
    obfs: true
  - name: ts-range-only
    type: tsubasa
    server: 203.0.113.10
    port-range: "30000-30063"
    port-hop: 30
    password: pw2
  - name: ts-tcp-sni
    type: tsubasa
    server: 203.0.113.10
    port: 443
    password: pw3
    transport: tcp
    obfs: true
    sni: www.bing.com
`)
	req := httptest.NewRequest(http.MethodGet, "/api/clash/subscribe?t=auto", nil)
	req.Header.Set("User-Agent", "NekoBox/Android/1.4.2 (Prefer ClashMeta Format)")
	if got := resolveClientType(req); got != "v2ray" {
		t.Fatalf("NekoBox ?t=auto 应识别为 v2ray，got=%q", got)
	}
	if !isNekoBoxSubscriptionRequest(req) {
		t.Fatalf("isNekoBoxSubscriptionRequest 应返回 true")
	}

	h := &SubscriptionHandler{}
	out, err := h.convertSubscriptionWithOptions(context.Background(), yamlData, "v2ray", true)
	if err != nil {
		t.Fatalf("convertSubscriptionWithOptions 失败: %v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(out))
	if err != nil {
		t.Fatalf("输出不是有效 base64: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(decoded)), "\n")
	if len(lines) != 4 {
		t.Fatalf("期望 4 条 URI（1 cns + 3 tsubasa），got=%d:\n%s", len(lines), string(decoded))
	}
	if !strings.HasPrefix(lines[0], "cns://") {
		t.Fatalf("第 1 条应为 cns://，got=%s", lines[0])
	}
	for i := 1; i < 4; i++ {
		if !strings.HasPrefix(lines[i], "tsubasa://import/v1/") {
			t.Fatalf("第 %d 条 tsubasa 必须为 NekoBox 可解析的 tsubasa://import/v1/，got=%s", i+1, lines[i])
		}
		node, perr := ParseProxyURL(lines[i])
		if perr != nil {
			t.Fatalf("第 %d 条 tsubasa import/v1 无法回读: %v (%s)", i+1, perr, lines[i])
		}
		if node["type"] != "tsubasa" || proxyIntField(node, "port") <= 0 {
			t.Fatalf("第 %d 条回读字段缺失: %#v", i+1, node)
		}
	}
	// 验证第 4 条（transport=tcp + sni）在 import/v1 JSON 中保留了 transport 和 sni
	raw4, err := decodeBase64Flexible(strings.TrimPrefix(lines[3], "tsubasa://import/v1/"))
	if err != nil {
		t.Fatalf("解码第 4 条失败: %v", err)
	}
	var payload4 tsubasaImportV1Payload
	if err := json.Unmarshal(raw4, &payload4); err != nil {
		t.Fatalf("解析第 4 条 JSON 失败: %v (%s)", err, raw4)
	}
	if payload4.Transport != "tcp" || payload4.SNI != "www.bing.com" {
		t.Fatalf("第 4 条应保留 transport/sni: %s", raw4)
	}
}
